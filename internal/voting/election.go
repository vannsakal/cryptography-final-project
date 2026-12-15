package voting

import (
	"errors"
	"fmt"
	"strings"

	"votara/internal/crypto"
	"votara/internal/model"
)

// CreateElection creates the single draft election.
//
// The election starts in CREATED state: candidates may still be added, and
// nobody may vote yet.
func (s *Service) CreateElection(title string) (*model.Election, error) {
	if err := s.requireAdmin(); err != nil {
		return nil, err
	}

	title = strings.TrimSpace(title)
	if err := checkText("election title", title, maxTitleLen); err != nil {
		return nil, err
	}

	if _, err := s.loadElection(); err == nil {
		return nil, ErrElectionExists
	} else if !errors.Is(err, ErrNoElection) {
		return nil, err
	}

	// Every election gets two independent key pairs:
	//   X25519  encrypts ballots (private half used only at tally)
	//   Ed25519 signs stored ballot records (public half verifies)
	// Only the public halves are published in election.json.
	privateKey, publicKey, err := crypto.GenerateElectionKeyPair()
	if err != nil {
		return nil, err
	}
	signingKey, signingPublicKey, err := crypto.GenerateSigningKeyPair()
	if err != nil {
		return nil, err
	}

	keys := model.ElectionKeys{
		ElectionID:        electionID,
		PublicKey:         b64enc(publicKey),
		PrivateKey:        b64enc(privateKey),
		SigningPublicKey:  b64enc(signingPublicKey),
		SigningPrivateKey: b64enc(signingKey),
		CreatedAt:         nowUTC(),
	}
	if err := s.st.Save(fileKeys, keys); err != nil {
		return nil, err
	}

	el := &model.Election{
		ID:        electionID,
		Title:     title,
		Status:    model.StatusCreated,
		PublicKey: keys.PublicKey,
		CreatedAt: nowUTC(),
	}
	if err := s.saveElection(el); err != nil {
		return nil, err
	}

	_ = s.audit(EventElectionCreated, "admin", "election "+el.ID+" created")
	return el, nil
}

// AddCandidate registers a candidate and attaches it to the draft election.
//
// Candidates can only be added while the election is CREATED. Once the
// election is OPEN, the candidate list is frozen: this stops an administrator
// from slipping a new candidate in after voting has begun.
func (s *Service) AddCandidate(id, name string) (model.Candidate, error) {
	if err := s.requireAdmin(); err != nil {
		return model.Candidate{}, err
	}

	el, err := s.loadElection()
	if err != nil {
		return model.Candidate{}, err
	}
	if el.Status != model.StatusCreated {
		return model.Candidate{}, fmt.Errorf("%w: election is %s", ErrElectionLocked, el.Status)
	}

	id = normalizeID(id)
	name = strings.TrimSpace(name)

	if !idPattern.MatchString(id) {
		return model.Candidate{}, fmt.Errorf(
			"%w: candidate ID must be 2-32 letters, digits, '-' or '_'", ErrInvalidInput)
	}
	if err := checkText("candidate name", name, maxNameLen); err != nil {
		return model.Candidate{}, err
	}

	registry, err := s.loadCandidates()
	if err != nil {
		return model.Candidate{}, err
	}
	if len(registry.Candidates) >= maxCandidates {
		return model.Candidate{}, fmt.Errorf(
			"%w: this election already has the maximum of %d candidates", ErrInvalidInput, maxCandidates)
	}
	for _, c := range registry.Candidates {
		if c.ID == id {
			return model.Candidate{}, fmt.Errorf("%w: candidate %s already exists", ErrInvalidInput, id)
		}
	}

	c := model.Candidate{ID: id, Name: name}
	registry.Candidates = append(registry.Candidates, c)
	if err := s.st.Save(fileCandidates, registry); err != nil {
		return model.Candidate{}, err
	}

	el.CandidateIDs = append(el.CandidateIDs, id)
	if err := s.saveElection(el); err != nil {
		return model.Candidate{}, err
	}

	_ = s.audit(EventCandidateRegistered, "admin", "candidate "+c.ID+" registered")
	return c, nil
}

// Candidates returns the candidates currently relevant to the UI:
// the draft list while CREATED, the frozen snapshot once OPEN or CLOSED.
func (s *Service) Candidates() ([]model.Candidate, error) {
	el, err := s.loadElection()
	if err != nil {
		return nil, err
	}
	if el.Status != model.StatusCreated {
		return el.Candidates, nil
	}

	registry, err := s.loadCandidates()
	if err != nil {
		return nil, err
	}
	out := make([]model.Candidate, 0, len(el.CandidateIDs))
	for _, id := range el.CandidateIDs {
		if c, ok := findCandidate(registry.Candidates, id); ok {
			out = append(out, c)
		}
	}
	return out, nil
}

// OpenElection moves CREATED -> OPEN and freezes the candidate snapshot.
func (s *Service) OpenElection() (*model.Election, error) {
	if err := s.requireAdmin(); err != nil {
		return nil, err
	}

	el, err := s.loadElection()
	if err != nil {
		return nil, err
	}
	if el.Status != model.StatusCreated {
		return nil, fmt.Errorf("%w: election is already %s", ErrInvalidState, el.Status)
	}
	if len(el.CandidateIDs) == 0 {
		return nil, ErrNoCandidates
	}

	registry, err := s.loadCandidates()
	if err != nil {
		return nil, err
	}

	snapshot := make([]model.Candidate, 0, len(el.CandidateIDs))
	for _, id := range el.CandidateIDs {
		c, ok := findCandidate(registry.Candidates, id)
		if !ok {
			return nil, fmt.Errorf("%w: candidate %s is missing from the registry",
				ErrInvalidState, id)
		}
		snapshot = append(snapshot, c)
	}

	at := nowUTC()
	el.Candidates = snapshot
	el.Status = model.StatusOpen
	el.OpenedAt = &at
	if err := s.saveElection(el); err != nil {
		return nil, err
	}
	_ = s.audit(EventElectionOpened, "admin", "election "+el.ID+" opened; candidate list frozen")
	return el, nil
}

// CloseElection moves OPEN -> CLOSED. Voting is blocked from this moment.
func (s *Service) CloseElection() (*model.Election, error) {
	if err := s.requireAdmin(); err != nil {
		return nil, err
	}

	el, err := s.loadElection()
	if err != nil {
		return nil, err
	}
	if el.Status != model.StatusOpen {
		return nil, fmt.Errorf("%w: election is %s, not OPEN", ErrInvalidState, el.Status)
	}

	at := nowUTC()
	el.Status = model.StatusClosed
	el.ClosedAt = &at

	if err := s.saveElection(el); err != nil {
		return nil, err
	}
	_ = s.audit(EventElectionClosed, "admin", "election "+el.ID+" closed")
	return el, nil
}

// Status returns the current election. It returns ErrNoElection before one
// has been created.
func (s *Service) Status() (*model.Election, error) {
	return s.loadElection()
}

// Counts returns aggregate totals for the status screen. These are counts
// only; they reveal nothing about individual choices.
func (s *Service) Counts() (voters, ballots int, err error) {
	vl, err := s.loadVoters()
	if err != nil {
		return 0, 0, err
	}
	bl, err := s.loadBallots()
	if err != nil {
		return 0, 0, err
	}
	return len(vl.Voters), len(bl.Ballots), nil
}
