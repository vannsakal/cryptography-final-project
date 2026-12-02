package model

import "time"

// AuditEvent is one entry in the append-only audit log.
// Never put a voter next to their choice.
// Hash = SHA-256(Seq, Time, Type, Actor, Details, PrevHash).
// Editing any field breaks this hash and every later link.
type AuditEvent struct {
	Seq      int       `json:"seq"`
	Time     time.Time `json:"time"`
	Type     string    `json:"type"`
	Actor    string    `json:"actor"`   // voter ID, "admin", or "system"
	Details  string    `json:"details"` // must not contain a choice
	PrevHash string    `json:"prev_hash"`
	Hash     string    `json:"hash"`
}

// AuditLog is the JSON wrapper for audit.json.
type AuditLog struct {
	Events []AuditEvent `json:"events"`
}

// CheckResult is one section of the verification report.
type CheckResult struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail,omitempty"`
}

// VerificationReport is the full verification result.
// Passed is true only when every check is OK.
type VerificationReport struct {
	ElectionID string        `json:"election_id"`
	Checks     []CheckResult `json:"checks"`
	Passed     bool          `json:"passed"`
}
