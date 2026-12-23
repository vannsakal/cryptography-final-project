package model

import "time"

// AuditEvent is one entry in the append-only audit log.
//
// PRIVACY RULE: Details must never contain a candidate choice next to a
// voter identity. "USER001 successfully cast a ballot" is allowed;
// "USER001 voted for Alice" is forbidden.
//
// Hash chaining: Hash = SHA-256(Seq, Time, Type, Actor, Details, PrevHash).
// Changing any field of any event breaks that event's hash; changing the
// event also breaks the PrevHash link of every later event. This detects
// edits and reordering, but it cannot detect truncation of the tail without
// an external witness.
type AuditEvent struct {
	Seq      int       `json:"seq"`
	Time     time.Time `json:"time"`
	Type     string    `json:"type"`
	Actor    string    `json:"actor"`   // voter ID, "admin", or "system"
	Details  string    `json:"details"` // must be safe: no candidate choices
	PrevHash string    `json:"prev_hash"`
	Hash     string    `json:"hash"`
}

// AuditLog is the JSON envelope for audit.json.
type AuditLog struct {
	Events []AuditEvent `json:"events"`
}

// CheckResult is one section of the election verification report.
type CheckResult struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail,omitempty"`
}

// VerificationReport is the complete output of election verification.
// Passed is true only when every Check is OK.
type VerificationReport struct {
	ElectionID string        `json:"election_id"`
	Checks     []CheckResult `json:"checks"`
	Passed     bool          `json:"passed"`
}
