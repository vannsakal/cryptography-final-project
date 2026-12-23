package model

import "time"

// Ballot is one cast ballot. It lives in ballots.json.
//
// PRIVACY RULE: this struct has no voter field, and it must never get one.
// The type itself makes the voter -> candidate link impossible to store.
//
// PHASE 3: the selected candidate is inside Ciphertext, sealed to the
// election public key. PHASE 4: the whole record (everything except
// Signature) is covered by an Ed25519 signature, so any modification of the
// stored record is detectable.
//
// The fields are public metadata needed to decrypt and to bind the ballot:
//
//   - BallotID     random 128-bit identifier (AAD binding + replay detection)
//   - ElectionID   which election the ballot belongs to
//   - EphemeralPub per-ballot X25519 public key (needed for decryption)
//   - Nonce        per-ballot AES-GCM nonce (needed for decryption)
//   - Ciphertext   AES-256-GCM sealed {election_id, candidate_id, nonce}
//   - CastAt       acceptance time; see limitation about timing correlation
//   - Signature    Ed25519 signature over the canonical record
//
// AES-GCM protects the ciphertext. Ed25519 protects the stored record as a
// whole (including the public fields AES-GCM does not cover). Neither one
// hides the voter, because no voter reference is stored.
type Ballot struct {
	BallotID     string    `json:"ballot_id"`
	ElectionID   string    `json:"election_id"`
	EphemeralPub string    `json:"ephemeral_pub"` // base64 X25519 public key
	Nonce        string    `json:"nonce"`         // base64 12-byte GCM nonce
	Ciphertext   string    `json:"ciphertext"`    // base64 AES-256-GCM output
	CastAt       time.Time `json:"cast_at"`
	Signature    string    `json:"signature"` // base64 Ed25519 signature
}

// BallotList is the JSON envelope for ballots.json.
type BallotList struct {
	Ballots []Ballot `json:"ballots"`
}

// ElectionKeys is the election's key material (keys/election.keys.json).
//
// Two independent key pairs, with different jobs:
//
//	X25519   encrypts ballots; private half is used only at tally time
//	Ed25519  signs stored ballot records; private half is used when a ballot
//	         is accepted, public half verifies at tally/verification time
//
// LIMITATION: both private keys are stored on local disk so the prototype
// can run unattended. Anyone who can read this file can decrypt every ballot
// and forge signatures. Real systems keep them in an HSM or split them with
// threshold cryptography.
type ElectionKeys struct {
	ElectionID string `json:"election_id"`

	PublicKey  string `json:"public_key"`  // base64 X25519 public key
	PrivateKey string `json:"private_key"` // base64 X25519 private key (SECRET)

	SigningPublicKey  string `json:"signing_public_key"`  // base64 Ed25519 public key
	SigningPrivateKey string `json:"signing_private_key"` // base64 Ed25519 private key (SECRET)

	CreatedAt time.Time `json:"created_at"`
}
