package voting

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"votara/internal/model"
	"votara/internal/store"
)

// Audit event types. Keeping them as constants avoids typos in the chain and
// makes it easy to see the complete list of security-relevant actions.
const (
	EventElectionCreated       = "ELECTION_CREATED"
	EventCandidateRegistered   = "CANDIDATE_REGISTERED"
	EventVoterRegistered       = "VOTER_REGISTERED"
	EventElectionOpened        = "ELECTION_OPENED"
	EventElectionClosed        = "ELECTION_CLOSED"
	EventVoteCast              = "VOTE_CAST"
	EventDuplicateVoteBlocked  = "DUPLICATE_VOTE_BLOCKED"
	EventReplayBlocked         = "REPLAY_BLOCKED"
	EventInvalidBallot         = "INVALID_BALLOT"
	EventBallotIntegrityFailed = "BALLOT_INTEGRITY_FAILURE"
	EventVerificationStarted   = "VERIFICATION_STARTED"
	EventVerificationCompleted = "VERIFICATION_COMPLETED"
)

// auditGenesis is the PrevHash of the first event: 32 zero bytes, hex.
const auditGenesis = "0000000000000000000000000000000000000000000000000000000000000000"

// eventHash computes the hash of an audit event.
//
// The input is a fixed newline-separated field list, not JSON, so the result
// does not depend on encoder details. None of these fields may contain a
// newline (IDs are validated, details are fixed strings), which keeps the
// encoding unambiguous.
func eventHash(ev model.AuditEvent) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf(
		"%d\n%s\n%s\n%s\n%s\n%s",
		ev.Seq,
		ev.Time.UTC().Format(time.RFC3339Nano),
		ev.Type,
		ev.Actor,
		ev.Details,
		ev.PrevHash,
	)))
	return hex.EncodeToString(sum[:])
}

func (s *Service) loadAudit() (*model.AuditLog, error) {
	var log model.AuditLog
	err := s.st.Load(fileAudit, &log)
	if errors.Is(err, store.ErrNotFound) {
		return &model.AuditLog{}, nil
	}
	if err != nil {
		return nil, err
	}
	return &log, nil
}

// audit appends one event to the hash chain.
//
// It is called after the action it records has happened, so callers treat a
// failure as a warning rather than rolling back the action.
func (s *Service) audit(eventType, actor, details string) error {
	log, err := s.loadAudit()
	if err != nil {
		return err
	}

	seq := 1
	prev := auditGenesis
	if n := len(log.Events); n > 0 {
		seq = log.Events[n-1].Seq + 1
		prev = log.Events[n-1].Hash
	}

	ev := model.AuditEvent{
		Seq:      seq,
		Time:     nowUTC(),
		Type:     eventType,
		Actor:    actor,
		Details:  details,
		PrevHash: prev,
	}
	ev.Hash = eventHash(ev)

	log.Events = append(log.Events, ev)
	return s.st.Save(fileAudit, log)
}

// AuditEvents returns the audit log for display. Admin login is required
// because the log contains voter IDs (but never candidate choices).
func (s *Service) AuditEvents() ([]model.AuditEvent, error) {
	if err := s.requireAdmin(); err != nil {
		return nil, err
	}
	log, err := s.loadAudit()
	if err != nil {
		return nil, err
	}
	return log.Events, nil
}

// checkAuditChain validates sequence numbers, hash links and hashes.
func checkAuditChain(log *model.AuditLog) (bool, string) {
	prev := auditGenesis
	for i, ev := range log.Events {
		if ev.Seq != i+1 {
			return false, fmt.Sprintf("event %d has sequence %d, want %d", i, ev.Seq, i+1)
		}
		if ev.PrevHash != prev {
			return false, fmt.Sprintf("event %d previous-hash link is broken", ev.Seq)
		}
		if got := eventHash(ev); got != ev.Hash {
			return false, fmt.Sprintf("event %d hash does not match its content", ev.Seq)
		}
		prev = ev.Hash
	}
	return true, fmt.Sprintf("%d audit event(s) verified", len(log.Events))
}
