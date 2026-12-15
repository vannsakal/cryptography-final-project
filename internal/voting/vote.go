package voting

import (
	"errors"
	"fmt"

	"votara/internal/crypto"
	"votara/internal/model"
)

// CheckVoter performs the eligibility checks that must happen before the
// candidate list is shown:
//
//  1. an election exists and is OPEN
//  2. the voter is registered
//  3. the PIN is correct
//  4. the voter has not already voted
//
// It returns a copy of the voter with the PIN hash cleared, so the UI can
// never accidentally print or store it.
func (s *Service) CheckVoter(userID, pin string) (model.Voter, error) {
	userID = normalizeID(userID)
	if !idPattern.MatchString(userID) {
		return model.Voter{}, ErrUnknownVoter
	}

	el, err := s.loadElection()
	if err != nil {
		return model.Voter{}, err
	}
	switch el.Status {
	case model.StatusOpen:
		// ok
	case model.StatusClosed:
		return model.Voter{}, ErrElectionClosed
	default:
		return model.Voter{}, ErrElectionNotOpen
	}

	voters, err := s.loadVoters()
	if err != nil {
		return model.Voter{}, err
	}

	idx := voterIndex(voters.Voters, userID)
	if idx < 0 {
		return model.Voter{}, ErrUnknownVoter
	}
	v := voters.Voters[idx]

	// Bound the work done by Argon2. The PIN is supplied by an unauthenticated
	// voter, so it must not be able to force hashing of an arbitrarily large
	// string. This runs after the voter lookup so an unknown User ID is
	// reported as such, rather than as a bad PIN.
	if len(pin) < minPINLen || len(pin) > maxPINLen {
		return model.Voter{}, ErrBadPIN
	}

	ok, err := crypto.VerifyPassword(v.PinHash, pin)
	if err != nil {
		return model.Voter{}, err
	}
	if !ok {
		// The UI deliberately distinguishes "Incorrect User ID" from
		// "Incorrect PIN" so a voter knows which credential to fix. This
		// permits user-ID enumeration; it is acceptable for this prototype
		// because the voter registry is not secret, but it would not be
		// appropriate for a public election. The PIN itself is never echoed.
		return model.Voter{}, ErrBadPIN
	}

	if v.HasVoted {
		// Security event: the voter ID is recorded, the choice is not.
		_ = s.audit(EventDuplicateVoteBlocked, v.UserID, "duplicate vote attempt blocked")
		return model.Voter{}, ErrDuplicateVote
	}

	v.PinHash = model.PasswordHash{}
	return v, nil
}

// CastVote performs the full voting flow.
//
// The security-relevant ordering is deliberate:
//
//	verify voter -> validate candidate -> encrypt + sign
//	             -> mark voter as voted -> accept into the ballot box
//
// Encryption and signing happen BEFORE any state is changed, so a failure
// cannot consume the voter's vote. The voter is marked BEFORE the ballot is
// stored: if the process crashes between the two writes, the voter loses
// their vote (availability) rather than being able to vote twice (integrity).
//
// PRIVACY: this function is the only place where identity and ballot meet,
// and it happens in memory only. The Ballot struct has no voter field. The
// audit event names the voter but never the candidate.
func (s *Service) CastVote(userID, pin, candidateID string) (*model.Ballot, error) {
	voter, err := s.CheckVoter(userID, pin)
	if err != nil {
		return nil, err
	}

	el, err := s.loadElection()
	if err != nil {
		return nil, err
	}

	candidateID = normalizeID(candidateID)
	if !idPattern.MatchString(candidateID) {
		// Do not echo unbounded user input back to the browser.
		return nil, fmt.Errorf("%w: candidate selection is invalid", ErrUnknownCandidate)
	}
	if _, ok := findCandidate(el.Candidates, candidateID); !ok {
		return nil, fmt.Errorf("%w: %q is not on the ballot", ErrUnknownCandidate, candidateID)
	}

	keys, err := s.loadKeys()
	if err != nil {
		return nil, err
	}

	ballotID, err := randomHex(16) // 128-bit random identifier
	if err != nil {
		return nil, err
	}

	// Pure function: builds the encrypted, signed record, writes nothing.
	ballot, err := s.sealBallot(keys, el.ID, ballotID, candidateID)
	if err != nil {
		return nil, err
	}

	// --- the two writes that implement one-person-one-vote -----------------
	voters, err := s.loadVoters()
	if err != nil {
		return nil, err
	}
	idx := voterIndex(voters.Voters, voter.UserID)
	if idx < 0 {
		return nil, ErrUnknownVoter
	}
	if voters.Voters[idx].HasVoted {
		return nil, ErrDuplicateVote
	}
	voters.Voters[idx].HasVoted = true
	if err := s.saveVoters(voters); err != nil {
		return nil, err
	}

	if err := s.acceptBallot(el, keys, ballot); err != nil {
		return nil, err
	}

	// Audit after the vote is committed. The event contains the voter ID and
	// the fact that a ballot was cast -- never the candidate.
	_ = s.audit(EventVoteCast, voter.UserID, "successfully cast a ballot")

	return &ballot, nil
}

// acceptBallot is the ballot-box gate. It validates one signed record and
// appends it to the ballot store. Replay protection lives here: a BallotID
// that is already in the store is rejected, regardless of how it got there.
//
// It deliberately knows nothing about voters.
func (s *Service) acceptBallot(el *model.Election, keys *model.ElectionKeys, b model.Ballot) error {
	if b.ElectionID != el.ID {
		return fmt.Errorf("%w: ballot election ID is %q", ErrElectionMismatch, b.ElectionID)
	}
	if err := s.verifyBallotSignature(keys, b); err != nil {
		return err
	}

	ballots, err := s.loadBallots()
	if err != nil {
		return err
	}

	// Replay protection: explicit duplicate-ID detection. Relying on random
	// ID generation alone would not detect a resubmitted record.
	for _, existing := range ballots.Ballots {
		if existing.BallotID == b.BallotID {
			return ErrReplay
		}
	}

	inner, err := s.openBallot(keys, b)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidBallot, err)
	}
	if _, ok := findCandidate(el.Candidates, inner.CandidateID); !ok {
		return ErrUnknownCandidate
	}

	ballots.Ballots = append(ballots.Ballots, b)
	return s.saveBallots(ballots)
}

// SubmitBallot accepts an already-signed ballot record, as an external
// client would. It is the entry point used by the security demonstrations and
// by tests to attempt replay and tampering.
//
// It deliberately has no voter parameter: the ballot box does not know who
// submitted a ballot. One-vote-per-voter is enforced by CastVote, and the
// verification report cross-checks the two counts.
func (s *Service) SubmitBallot(b model.Ballot) error {
	el, err := s.loadElection()
	if err != nil {
		return err
	}
	if el.Status != model.StatusOpen {
		if el.Status == model.StatusClosed {
			return ErrElectionClosed
		}
		return ErrElectionNotOpen
	}

	keys, err := s.loadKeys()
	if err != nil {
		return err
	}

	if err := s.acceptBallot(el, keys, b); err != nil {
		switch {
		case errors.Is(err, ErrReplay):
			_ = s.audit(EventReplayBlocked, "system", "ballot "+b.BallotID+" rejected as replay")
		case errors.Is(err, ErrBadSignature):
			_ = s.audit(EventInvalidBallot, "system", "invalid ballot rejected: signature verification failed")
		default:
			_ = s.audit(EventInvalidBallot, "system", "invalid ballot rejected")
		}
		return err
	}

	_ = s.audit(EventVoteCast, "system", "externally submitted ballot accepted")
	return nil
}

// Ballots returns a copy of the stored (encrypted) ballot records. The
// records contain no voter identity, so exposing them is safe.
func (s *Service) Ballots() ([]model.Ballot, error) {
	bl, err := s.loadBallots()
	if err != nil {
		return nil, err
	}
	out := make([]model.Ballot, len(bl.Ballots))
	copy(out, bl.Ballots)
	return out, nil
}
