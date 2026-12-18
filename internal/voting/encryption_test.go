package voting

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"votara/internal/crypto"
	"votara/internal/model"
)

// readBallotFile loads ballots.json exactly as it sits on disk.
func readBallotFile(t *testing.T, dir string) model.BallotList {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, "ballots.json"))
	if err != nil {
		t.Fatalf("read ballots.json: %v", err)
	}
	var bl model.BallotList
	if err := json.Unmarshal(raw, &bl); err != nil {
		t.Fatalf("parse ballots.json: %v", err)
	}
	return bl
}

func writeBallotFile(t *testing.T, dir string, bl model.BallotList) {
	t.Helper()
	raw, err := json.MarshalIndent(bl, "", "  ")
	if err != nil {
		t.Fatalf("marshal ballots: %v", err)
	}
	raw = append(raw, '\n')
	if err := os.WriteFile(filepath.Join(dir, "ballots.json"), raw, 0o600); err != nil {
		t.Fatalf("write ballots.json: %v", err)
	}
}

func TestElectionPublishesPublicKey(t *testing.T) {
	svc, _ := readyService(t)

	el, err := svc.Status()
	must(t, err)
	if el.PublicKey == "" {
		t.Fatal("election has no public key")
	}
	raw, err := base64.StdEncoding.DecodeString(el.PublicKey)
	must(t, err)
	if len(raw) != 32 {
		t.Fatalf("public key is %d bytes, want 32", len(raw))
	}
}

func TestKeysFileIsOwnerOnly(t *testing.T) {
	_, dir := readyService(t)

	info, err := os.Stat(filepath.Join(dir, "keys", "election.keys.json"))
	must(t, err)
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("key file permissions = %04o, want 0600", perm)
	}
}

func TestStoredBallotContainsOnlyEncryptedData(t *testing.T) {
	svc, dir := openService(t)

	_, err := svc.CastVote("USER001", testPIN, "CAND01")
	must(t, err)

	bl := readBallotFile(t, dir)
	if len(bl.Ballots) != 1 {
		t.Fatalf("got %d ballots, want 1", len(bl.Ballots))
	}

	// Structural checks: every encryption field is present and well-formed.
	if len(bl.Ballots[0].EphemeralPub) == 0 || len(bl.Ballots[0].Nonce) == 0 || len(bl.Ballots[0].Ciphertext) == 0 {
		t.Fatal("ballot is missing encryption fields")
	}
	epk, err := base64.StdEncoding.DecodeString(bl.Ballots[0].EphemeralPub)
	must(t, err)
	if len(epk) != 32 {
		t.Fatalf("ephemeral public key is %d bytes, want 32", len(epk))
	}
	nonce, err := base64.StdEncoding.DecodeString(bl.Ballots[0].Nonce)
	must(t, err)
	if len(nonce) != 12 {
		t.Fatalf("nonce is %d bytes, want 12", len(nonce))
	}
	ct, err := base64.StdEncoding.DecodeString(bl.Ballots[0].Ciphertext)
	must(t, err)
	if len(ct) <= 16 {
		t.Fatal("ciphertext is too short to contain a GCM tag")
	}
}

// TestBallotStoreHidesCandidate is the Phase 3/4 privacy check: the ballot
// record has no plaintext candidate field, and its deterministic metadata
// carries neither a candidate token nor a voter token.
//
// The encrypted fields are deliberately excluded from substring matching:
// they are base64 of random bytes, where a short name can appear by chance.
func TestBallotStoreHidesCandidate(t *testing.T) {
	svc, dir := openService(t)

	_, err := svc.CastVote("USER001", testPIN, "CAND01")
	must(t, err)

	raw, err := os.ReadFile(filepath.Join(dir, "ballots.json"))
	must(t, err)

	var doc struct {
		Ballots []map[string]json.RawMessage `json:"ballots"`
	}
	must(t, json.Unmarshal(raw, &doc))
	if len(doc.Ballots) != 1 {
		t.Fatalf("got %d ballot records, want 1", len(doc.Ballots))
	}

	allowed := map[string]bool{
		"ballot_id": true, "election_id": true, "ephemeral_pub": true,
		"nonce": true, "ciphertext": true, "cast_at": true, "signature": true,
	}
	for key := range doc.Ballots[0] {
		if !allowed[key] {
			t.Fatalf("ballot record contains unexpected field %q", key)
		}
	}

	for _, key := range []string{"ballot_id", "election_id", "cast_at"} {
		value := string(doc.Ballots[0][key])
		for _, secret := range []string{"CAND01", "Alice", "USER001", "Voter One"} {
			if strings.Contains(value, secret) {
				t.Fatalf("ballot field %q exposes %q", key, secret)
			}
		}
	}
}

func TestEncryptedBallotsAreRandomized(t *testing.T) {
	svc, dir := openService(t)
	_, err := svc.RegisterVoter("USER002", "Voter Two", testPIN)
	must(t, err)

	_, err = svc.CastVote("USER001", testPIN, "CAND01")
	must(t, err)
	_, err = svc.CastVote("USER002", testPIN, "CAND01")
	must(t, err)

	bl := readBallotFile(t, dir)
	if len(bl.Ballots) != 2 {
		t.Fatalf("got %d ballots, want 2", len(bl.Ballots))
	}
	if bl.Ballots[0].Ciphertext == bl.Ballots[1].Ciphertext {
		t.Fatal("two votes for the same candidate produced identical ciphertext")
	}
	if bl.Ballots[0].EphemeralPub == bl.Ballots[1].EphemeralPub {
		t.Fatal("two ballots reused the ephemeral public key")
	}
}

// TestTamperedCiphertextIsExcluded shows that AES-GCM authentication catches a
// modified ballot and that the tally refuses to count it.
func TestTamperedCiphertextIsExcluded(t *testing.T) {
	svc, dir := openService(t)
	_, err := svc.CastVote("USER001", testPIN, "CAND01")
	must(t, err)
	_, err = svc.CloseElection()
	must(t, err)

	bl := readBallotFile(t, dir)
	raw, err := base64.StdEncoding.DecodeString(bl.Ballots[0].Ciphertext)
	must(t, err)
	raw[len(raw)-1] ^= 0xff // flip one bit of the authentication tag
	bl.Ballots[0].Ciphertext = base64.StdEncoding.EncodeToString(raw)
	writeBallotFile(t, dir, bl)

	result, err := svc.Tally()
	must(t, err)
	if result.Accepted != 0 || result.Invalid != 1 {
		t.Fatalf("accepted=%d invalid=%d, want 0/1", result.Accepted, result.Invalid)
	}
}

func TestTamperedBallotIDIsExcluded(t *testing.T) {
	svc, dir := openService(t)
	_, err := svc.CastVote("USER001", testPIN, "CAND01")
	must(t, err)
	_, err = svc.CloseElection()
	must(t, err)

	// The ballot ID is part of the AAD, so changing it must break decryption.
	bl := readBallotFile(t, dir)
	bl.Ballots[0].BallotID = strings.Repeat("a", 32)
	writeBallotFile(t, dir, bl)

	result, err := svc.Tally()
	must(t, err)
	if result.Accepted != 0 || result.Invalid != 1 {
		t.Fatalf("accepted=%d invalid=%d, want 0/1", result.Accepted, result.Invalid)
	}
}

// TestWrongElectionKeyIsExcluded replaces the private key, simulating a ballot
// that was encrypted for a different election.
func TestWrongElectionKeyIsExcluded(t *testing.T) {
	svc, _ := openService(t)
	_, err := svc.CastVote("USER001", testPIN, "CAND01")
	must(t, err)
	_, err = svc.CloseElection()
	must(t, err)

	wrongPriv, wrongPub, err := crypto.GenerateElectionKeyPair()
	must(t, err)

	keys, err := svc.loadKeys()
	must(t, err)
	keys.PrivateKey = b64enc(wrongPriv)
	keys.PublicKey = b64enc(wrongPub)
	must(t, svc.st.Save(fileKeys, keys))

	result, err := svc.Tally()
	must(t, err)
	if result.Accepted != 0 || result.Invalid != 1 {
		t.Fatalf("accepted=%d invalid=%d, want 0/1", result.Accepted, result.Invalid)
	}
}

// TestValidBallotsSurviveEncryptionRoundTrip confirms the ordinary path still
// counts correctly after the plaintext field was replaced.
func TestEncryptedTallyCountsCorrectly(t *testing.T) {
	svc, _ := openService(t)
	_, err := svc.RegisterVoter("USER002", "Voter Two", testPIN)
	must(t, err)
	_, err = svc.RegisterVoter("USER003", "Voter Three", testPIN)
	must(t, err)

	_, err = svc.CastVote("USER001", testPIN, "CAND01")
	must(t, err)
	_, err = svc.CastVote("USER002", testPIN, "CAND02")
	must(t, err)
	_, err = svc.CastVote("USER003", testPIN, "CAND02")
	must(t, err)
	_, err = svc.CloseElection()
	must(t, err)

	result, err := svc.Tally()
	must(t, err)
	if result.Counts["CAND01"] != 1 || result.Counts["CAND02"] != 2 {
		t.Fatalf("counts = %+v, want CAND01=1 CAND02=2", result.Counts)
	}
	if result.Accepted != 3 || result.Invalid != 0 {
		t.Fatalf("accepted=%d invalid=%d, want 3/0", result.Accepted, result.Invalid)
	}
}
