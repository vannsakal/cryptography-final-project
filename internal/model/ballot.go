package model

import "time"

// Ballot is one cast vote (ballots.json).
// It has no voter field, so a vote cannot be linked to a person.
// Ciphertext holds the encrypted choice.
// Signature protects the whole record from edits.
type Ballot struct {
	BallotID     string    `json:"ballot_id"`
	ElectionID   string    `json:"election_id"`
	EphemeralPub string    `json:"ephemeral_pub"` // base64 X25519 public key
	Nonce        string    `json:"nonce"`         // base64 12-byte AES-GCM nonce
	Ciphertext   string    `json:"ciphertext"`    // base64 AES-256-GCM output
	CastAt       time.Time `json:"cast_at"`
	Signature    string    `json:"signature"` // base64 Ed25519 signature
}

// BallotList is the JSON wrapper for ballots.json.
type BallotList struct {
	Ballots []Ballot `json:"ballots"`
}

// ElectionKeys holds two key pairs (keys/election.keys.json).
// X25519 encrypts ballots. Ed25519 signs ballot records.
// LIMITATION: private keys are on disk, so anyone who reads
// this file can decrypt ballots and forge signatures.
type ElectionKeys struct {
	ElectionID string `json:"election_id"`

	PublicKey  string `json:"public_key"`  // base64 X25519 public key
	PrivateKey string `json:"private_key"` // base64 X25519 private key (SECRET)

	SigningPublicKey  string `json:"signing_public_key"`  // base64 Ed25519 public key
	SigningPrivateKey string `json:"signing_private_key"` // base64 Ed25519 private key (SECRET)

	CreatedAt time.Time `json:"created_at"`
}
