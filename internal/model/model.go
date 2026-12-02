// Package model holds the plain structs saved as JSON.
// There is no security logic here — just data.
package model

import "time"

// Election status values.
//
//	CREATED -> OPEN -> CLOSED
const (
	StatusCreated = "CREATED"
	StatusOpen    = "OPEN"
	StatusClosed  = "CLOSED"
)

// Voter is a registered voter (voters.json).
// It must never have a field for their choice.
type Voter struct {
	UserID       string       `json:"user_id"`   // e.g. USER001
	Name         string       `json:"name"`      // e.g. Alice
	PinHash      PasswordHash `json:"pin_hash"`  // Argon2id hash, never the PIN
	HasVoted     bool         `json:"has_voted"` // stops double voting
	RegisteredAt time.Time    `json:"registered_at"`
}

// VoterList is the JSON wrapper for voters.json.
type VoterList struct {
	Voters []Voter `json:"voters"`
}

// Candidate is a person who can receive votes.
type Candidate struct {
	ID   string `json:"id"`   // e.g. CAND01
	Name string `json:"name"` // e.g. Alice
}

// CandidateList is the JSON wrapper for candidates.json.
type CandidateList struct {
	Candidates []Candidate `json:"candidates"`
}

// Election is the current election (election.json).
// CandidateIDs is the draft list used while status is CREATED.
// Candidates is the frozen copy made when voting opens.
// PublicKey encrypts ballots; its private key is in keys/election.keys.json.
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

// TallyResult is the final count.
// It stores counts only, never who voted for whom.
type TallyResult struct {
	ElectionID string         `json:"election_id"`
	Counts     map[string]int `json:"counts"` // candidateID -> votes
	Accepted   int            `json:"accepted"`
	Invalid    int            `json:"invalid"`
}

// PasswordHash stores an Argon2id hash instead of the password,
// so a stolen data file does not reveal any password.
type PasswordHash struct {
	Algorithm string `json:"algorithm"`  // "argon2id"
	MemoryKiB uint32 `json:"memory_kib"` // memory cost
	Time      uint32 `json:"time"`       // iterations
	Threads   uint8  `json:"threads"`    // parallelism
	Salt      string `json:"salt"`       // base64
	Hash      string `json:"hash"`       // base64
}
