package voting

import (
	"fmt"
	"strings"

	"votara/internal/crypto"
	"votara/internal/model"
)

const (
	minPINLen = 4
	maxPINLen = 64
)

// RegisterVoter adds a voter to the identity store.
//
// The PIN is hashed with Argon2id before it is stored. The plaintext PIN is
// never written to disk and is not kept in memory after this function returns.
//
// Note the deliberate absence of any candidate field: registration records
// eligibility, not preference.
func (s *Service) RegisterVoter(userID, name, pin string) (model.Voter, error) {
	if err := s.requireAdmin(); err != nil {
		return model.Voter{}, err
	}

	userID = normalizeID(userID)
	name = strings.TrimSpace(name)

	if !idPattern.MatchString(userID) {
		return model.Voter{}, fmt.Errorf(
			"%w: voter ID must be 2-32 letters, digits, '-' or '_'", ErrInvalidInput)
	}
	if err := checkText("voter name", name, maxNameLen); err != nil {
		return model.Voter{}, err
	}
	if len(pin) < minPINLen || len(pin) > maxPINLen {
		return model.Voter{}, fmt.Errorf("%w: PIN must be %d-%d characters",
			ErrInvalidInput, minPINLen, maxPINLen)
	}

	voters, err := s.loadVoters()
	if err != nil {
		return model.Voter{}, err
	}
	if len(voters.Voters) >= maxVoters {
		return model.Voter{}, fmt.Errorf(
			"%w: the voter registry already holds the maximum of %d voters", ErrInvalidInput, maxVoters)
	}
	if voterIndex(voters.Voters, userID) >= 0 {
		return model.Voter{}, fmt.Errorf("%w: voter %s is already registered",
			ErrInvalidInput, userID)
	}

	pinHash, err := crypto.HashPassword(pin)
	if err != nil {
		return model.Voter{}, err
	}

	v := model.Voter{
		UserID:       userID,
		Name:         name,
		PinHash:      pinHash,
		HasVoted:     false,
		RegisteredAt: nowUTC(),
	}
	voters.Voters = append(voters.Voters, v)

	if err := s.saveVoters(voters); err != nil {
		return model.Voter{}, err
	}
	_ = s.audit(EventVoterRegistered, "admin", "voter "+v.UserID+" registered")
	return v, nil
}

// ListVoters returns registered voters for the admin screen.
// Hashes are stripped before the data leaves this package.
func (s *Service) ListVoters() ([]model.Voter, error) {
	if err := s.requireAdmin(); err != nil {
		return nil, err
	}
	voters, err := s.loadVoters()
	if err != nil {
		return nil, err
	}
	out := make([]model.Voter, len(voters.Voters))
	for i, v := range voters.Voters {
		v.PinHash = model.PasswordHash{} // never expose hashes to the UI
		out[i] = v
	}
	return out, nil
}
