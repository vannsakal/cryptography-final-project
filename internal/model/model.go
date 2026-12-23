// Package model holds the plain data structures that VOTARA stores on disk.
//
// There is deliberately no security logic in this package. Keeping the data
// separate from the behaviour makes it easy to answer the question that
// matters for privacy: "what exactly do we store about whom?"
package model

import "time"

// Election lifecycle states.
//
//	CREATED -> OPEN -> CLOSED
const (
	StatusCreated = "CREATED"
	StatusOpen    = "OPEN"
	StatusClosed  = "CLOSED"
)

// Voter is the IDENTITY record. It lives in voters.json.
//
// PRIVACY RULE: this struct must never grow a candidate/choice field.
// It answers three questions only: who is registered, are they eligible,
// and have they already voted.
type Voter struct {
	UserID       string       `json:"user_id"`   // e.g. USER001 (unique)
	Name         string       `json:"name"`      // e.g. Alice
	PinHash      PasswordHash `json:"pin_hash"`  // Argon2id hash, never the PIN
	HasVoted     bool         `json:"has_voted"` // duplicate-vote flag
	RegisteredAt time.Time    `json:"registered_at"`
}

// VoterList is the JSON envelope for voters.json.
type VoterList struct {
	Voters []Voter `json:"voters"`
}

// Candidate is a person who can receive votes.
type Candidate struct {
	ID   string `json:"id"`   // e.g. CAND01
	Name string `json:"name"` // e.g. Alice
}

// CandidateList is the JSON envelope for candidates.json (the registry).
type CandidateList struct {
	Candidates []Candidate `json:"candidates"`
}

// Election is the single current election (election.json).
//
// CandidateIDs is the editable draft list used only while Status is CREATED.
// Candidates is a frozen snapshot taken at OpenElection. Freezing matters:
// once voting starts, the set of valid candidates must not change.
//
// PublicKey is the election's X25519 public key (base64). It is safe to
// publish: it is used only to encrypt ballots. The matching private key lives
// in keys/election.keys.json and is used only at tally time.
type Election struct {
	ID           string      `json:"id"`
	Title        string      `json:"title"`
	Status       string      `json:"status"`
	PublicKey    string      `json:"public_key"`
	CandidateIDs []string    `json:"candidate_ids,omitempty"`
	Candidates   []Candidate `json:"candidates,omitempty"`
	CreatedAt    time.Time   `json:"created_at"`
	OpenedAt     *time.Time  `json:"opened_at,omitempty"`
	ClosedAt     *time.Time  `json:"closed_at,omitempty"`
}

// TallyResult is the aggregate outcome. It contains counts only; it never
// says which voter chose which candidate.
type TallyResult struct {
	ElectionID string         `json:"election_id"`
	Counts     map[string]int `json:"counts"` // candidateID -> votes
	Accepted   int            `json:"accepted"`
	Invalid    int            `json:"invalid"`
}

// PasswordHash is a self-describing password hash record (Argon2id).
// It is stored instead of the password itself, so a stolen data file does
// not directly reveal any password.
type PasswordHash struct {
	Algorithm string `json:"algorithm"`  // "argon2id"
	MemoryKiB uint32 `json:"memory_kib"` // memory cost
	Time      uint32 `json:"time"`       // iterations
	Threads   uint8  `json:"threads"`    // parallelism
	Salt      string `json:"salt"`       // base64
	Hash      string `json:"hash"`       // base64
}
