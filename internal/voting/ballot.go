package voting

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"votara/internal/crypto"
	"votara/internal/model"
)

// ballotPlaintext is the secret content of a ballot. It exists only in memory
// while a ballot is being sealed, and again while the tally decrypts.
// It is never written to disk.
type ballotPlaintext struct {
	ElectionID  string `json:"election_id"`
	CandidateID string `json:"candidate_id"`
	BallotNonce string `json:"ballot_nonce"` // 128-bit random value inside the ciphertext
}

func b64enc(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func b64dec(s string) ([]byte, error) {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("invalid base64 in ballot record: %w", err)
	}
	return b, nil
}

// ballotAAD binds a ciphertext to exactly one ballot slot in one election.
// Swapping the ciphertext into another ballot, or changing the election ID,
// makes decryption fail instead of silently producing a valid vote.
func ballotAAD(ballotID, electionID string) []byte {
	return []byte(ballotID + ":" + electionID)
}

// canonicalBallot is the exact byte string that Ed25519 signs.
//
// It covers every stored field except Signature itself, in a fixed order, so
// that changing ballot_id, election_id, ephemeral_pub, nonce, ciphertext or
// cast_at invalidates the signature. A newline-separated format is used
// instead of JSON so the signed bytes cannot drift with encoder changes.
func canonicalBallot(b model.Ballot) []byte {
	var sb strings.Builder
	sb.WriteString("votara-ballot-record-v1\n")
	fmt.Fprintf(&sb, "ballot_id=%s\n", b.BallotID)
	fmt.Fprintf(&sb, "election_id=%s\n", b.ElectionID)
	fmt.Fprintf(&sb, "ephemeral_pub=%s\n", b.EphemeralPub)
	fmt.Fprintf(&sb, "nonce=%s\n", b.Nonce)
	fmt.Fprintf(&sb, "ciphertext=%s\n", b.Ciphertext)
	fmt.Fprintf(&sb, "cast_at=%s\n", b.CastAt.UTC().Format(time.RFC3339Nano))
	return []byte(sb.String())
}

// signBallot attaches an Ed25519 signature over the canonical record.
func (s *Service) signBallot(keys *model.ElectionKeys, b model.Ballot) (model.Ballot, error) {
	privateKey, err := b64dec(keys.SigningPrivateKey)
	if err != nil {
		return model.Ballot{}, err
	}
	signature, err := crypto.SignMessage(privateKey, canonicalBallot(b))
	if err != nil {
		return model.Ballot{}, err
	}
	b.Signature = b64enc(signature)
	return b, nil
}

// verifyBallotSignature checks the Ed25519 signature of a stored record.
func (s *Service) verifyBallotSignature(keys *model.ElectionKeys, b model.Ballot) error {
	publicKey, err := b64dec(keys.SigningPublicKey)
	if err != nil {
		return err
	}
	signature, err := b64dec(b.Signature)
	if err != nil {
		return ErrBadSignature
	}
	if !crypto.VerifyMessage(publicKey, canonicalBallot(b), signature) {
		return ErrBadSignature
	}
	return nil
}

// sealBallot builds an encrypted, signed ballot record. It performs no
// writes, so a failure here cannot consume the voter's vote.
func (s *Service) sealBallot(keys *model.ElectionKeys, electionID, ballotID, candidateID string) (model.Ballot, error) {
	publicKey, err := b64dec(keys.PublicKey)
	if err != nil {
		return model.Ballot{}, err
	}

	innerNonce, err := randomHex(16)
	if err != nil {
		return model.Ballot{}, err
	}

	plaintext, err := json.Marshal(ballotPlaintext{
		ElectionID:  electionID,
		CandidateID: candidateID,
		BallotNonce: innerNonce,
	})
	if err != nil {
		return model.Ballot{}, fmt.Errorf("encode ballot payload: %w", err)
	}

	sealed, err := crypto.SealBallot(
		publicKey,
		plaintext,
		ballotAAD(ballotID, electionID),
		[]byte(electionID), // HKDF salt
	)
	if err != nil {
		return model.Ballot{}, err
	}

	ballot := model.Ballot{
		BallotID:     ballotID,
		ElectionID:   electionID,
		EphemeralPub: b64enc(sealed.EphemeralPub),
		Nonce:        b64enc(sealed.Nonce),
		Ciphertext:   b64enc(sealed.Ciphertext),
		CastAt:       nowUTC(),
	}

	ballot, err = s.signBallot(keys, ballot)
	if err != nil {
		return model.Ballot{}, err
	}

	// Sanity check: never accept a record we cannot verify ourselves.
	if err := s.verifyBallotSignature(keys, ballot); err != nil {
		return model.Ballot{}, fmt.Errorf("self-check of new ballot signature failed: %w", err)
	}

	return ballot, nil
}

// openBallot decrypts and parses one stored ballot.
//
// Every failure is reported as an error and the caller excludes the ballot
// from the tally. The error detail is not shown to the voter, because it
// would tell an attacker whether a change produced a valid GCM tag.
func (s *Service) openBallot(keys *model.ElectionKeys, ballot model.Ballot) (ballotPlaintext, error) {
	privateKey, err := b64dec(keys.PrivateKey)
	if err != nil {
		return ballotPlaintext{}, err
	}
	ephemeralPub, err := b64dec(ballot.EphemeralPub)
	if err != nil {
		return ballotPlaintext{}, err
	}
	nonce, err := b64dec(ballot.Nonce)
	if err != nil {
		return ballotPlaintext{}, err
	}
	ciphertext, err := b64dec(ballot.Ciphertext)
	if err != nil {
		return ballotPlaintext{}, err
	}

	plaintext, err := crypto.OpenBallot(
		privateKey,
		ephemeralPub,
		nonce,
		ciphertext,
		ballotAAD(ballot.BallotID, ballot.ElectionID),
		[]byte(ballot.ElectionID), // HKDF salt
	)
	if err != nil {
		return ballotPlaintext{}, err
	}

	var inner ballotPlaintext
	if err := json.Unmarshal(plaintext, &inner); err != nil {
		return ballotPlaintext{}, fmt.Errorf("invalid ballot payload: %w", err)
	}
	// Defence in depth: the outer record and the sealed payload must agree.
	if inner.ElectionID != ballot.ElectionID {
		return ballotPlaintext{}, fmt.Errorf("ballot election mismatch")
	}

	return inner, nil
}
