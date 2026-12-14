// Ballot encryption for VOTARA (Phase 3).
//
// Construction: hybrid public-key encryption
//
//	X25519 ephemeral-static ECDH -> HKDF-SHA256 -> AES-256-GCM
//
// Why each part is here:
//
//   - X25519 gives a shared secret between a fresh per-ballot ephemeral key
//     and the election's long-term public key. Only the election private key
//     can reconstruct that secret, so only the tally can decrypt.
//   - HKDF-SHA256 turns the raw ECDH output into a uniformly random 256-bit
//     AES key. Skipping HKDF is a classic mistake: ECDH output is not a key.
//   - AES-256-GCM provides confidentiality AND authentication. A modified
//     ciphertext, nonce, ephemeral key or associated data makes Open fail.
//   - Associated data (AAD) binds the ciphertext to one ballot ID and one
//     election ID, so a valid ciphertext cannot be transplanted into another
//     ballot slot or another election.
//
// The private key is stored on disk in this prototype. That is a documented
// limitation: real systems use an HSM or threshold decryption.
package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
)

const (
	// ballotKeySize is the AES-256 key length in bytes.
	ballotKeySize = 32
	// ballotNonceSize is the standard GCM nonce length in bytes.
	ballotNonceSize = 12
	// ballotHKDFInfo is the domain-separation string for this construction.
	// It ensures keys derived here are not reused for any other purpose.
	ballotHKDFInfo = "votara-ballot-v1"
)

// ErrDecrypt marks any failure to open a sealed ballot: wrong key, wrong AAD,
// modified ciphertext, or a malformed record. Callers must not tell an
// attacker which of those happened.
var ErrDecrypt = errors.New("ballot decryption failed")

// SealedBallot is the encrypted output. It contains no candidate information,
// only the data needed to decrypt later with the election private key.
type SealedBallot struct {
	EphemeralPub []byte // 32-byte X25519 public key, fresh for this ballot
	Nonce        []byte // 12-byte AES-GCM nonce, fresh for this ballot
	Ciphertext   []byte // AES-256-GCM ciphertext + 16-byte authentication tag
}

// GenerateElectionKeyPair creates the election's long-term X25519 key pair.
// The public key is published in election.json; the private key is written to
// keys/election.keys.json with 0600 permissions.
func GenerateElectionKeyPair() (privateKey, publicKey []byte, err error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generate election key: %w", err)
	}
	return priv.Bytes(), priv.PublicKey().Bytes(), nil
}

// SealBallot encrypts plaintext to the election public key.
//
// salt should be the election ID; aad should bind the ballot ID and election
// ID. Both are authenticated: changing either causes OpenBallot to fail.
func SealBallot(recipientPublicKey, plaintext, aad, salt []byte) (SealedBallot, error) {
	curve := ecdh.X25519()

	recipient, err := curve.NewPublicKey(recipientPublicKey)
	if err != nil {
		return SealedBallot{}, fmt.Errorf("invalid election public key: %w", err)
	}

	ephemeral, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return SealedBallot{}, fmt.Errorf("generate ephemeral key: %w", err)
	}

	shared, err := ephemeral.ECDH(recipient)
	if err != nil {
		return SealedBallot{}, fmt.Errorf("derive shared secret: %w", err)
	}

	key, err := deriveBallotKey(shared, salt)
	if err != nil {
		return SealedBallot{}, err
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return SealedBallot{}, fmt.Errorf("create AES cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return SealedBallot{}, fmt.Errorf("create GCM: %w", err)
	}

	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return SealedBallot{}, fmt.Errorf("generate nonce: %w", err)
	}

	ciphertext := aead.Seal(nil, nonce, plaintext, aad)

	return SealedBallot{
		EphemeralPub: ephemeral.PublicKey().Bytes(),
		Nonce:        nonce,
		Ciphertext:   ciphertext,
	}, nil
}

// OpenBallot decrypts a sealed ballot with the election private key.
//
// Every failure is returned as ErrDecrypt so callers cannot use error text to
// distinguish "wrong key" from "tampered ciphertext".
func OpenBallot(electionPrivateKey, ephemeralPub, nonce, ciphertext, aad, salt []byte) ([]byte, error) {
	curve := ecdh.X25519()

	priv, err := curve.NewPrivateKey(electionPrivateKey)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid election private key", ErrDecrypt)
	}
	epk, err := curve.NewPublicKey(ephemeralPub)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid ephemeral public key", ErrDecrypt)
	}

	shared, err := priv.ECDH(epk)
	if err != nil {
		return nil, fmt.Errorf("%w: key agreement failed", ErrDecrypt)
	}

	key, err := deriveBallotKey(shared, salt)
	if err != nil {
		return nil, err
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrDecrypt, err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrDecrypt, err)
	}

	if len(nonce) != aead.NonceSize() {
		return nil, fmt.Errorf("%w: invalid nonce length", ErrDecrypt)
	}

	plaintext, err := aead.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		// GCM authentication failed: wrong key, wrong AAD/salt, or a
		// modified ciphertext/nonce. We deliberately do not say which.
		return nil, fmt.Errorf("%w: authentication failed", ErrDecrypt)
	}
	return plaintext, nil
}

// deriveBallotKey runs HKDF-SHA256 over the ECDH shared secret.
// salt binds the derived key to an election; info separates this protocol
// from any other use of the same key material.
func deriveBallotKey(shared, salt []byte) ([]byte, error) {
	key, err := hkdf.Key(sha256.New, shared, salt, ballotHKDFInfo, ballotKeySize)
	if err != nil {
		return nil, fmt.Errorf("derive ballot key: %w", err)
	}
	return key, nil
}
