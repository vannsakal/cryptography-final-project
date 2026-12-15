// Package voting contains VOTARA's application logic: election lifecycle,
// voter and candidate management, casting a ballot, and tallying.
//
// The package is deliberately one package with one file per concern. That
// keeps related rules (for example "mark the voter before storing the
// ballot") in one place and avoids a web of tiny packages.
package voting

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"votara/internal/model"
	"votara/internal/store"
)

// Data file names. Keeping them in one place makes the storage layout easy
// to explain: three identity/registry files, one ballot file, one admin file.
const (
	fileVoters     = "voters.json"
	fileCandidates = "candidates.json"
	fileElection   = "election.json"
	fileBallots    = "ballots.json"
	fileAdmin      = "admin.json"
	fileKeys       = "keys/election.keys.json"
	fileAudit      = "audit.json"
)

// electionID is fixed because VOTARA runs one election at a time. Supporting
// several elections concurrently would complicate the demo without teaching
// anything extra.
const electionID = "ELEC-001"

// idPattern: 2-32 characters, letters/digits/dash/underscore. It keeps IDs
// readable in the CLI and avoids whitespace or control characters ending up
// in file names and log lines.
var idPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{2,32}$`)

// Server-side size limits. The browser also sets maxlength attributes, but
// those are only a usability hint: every value is re-checked here so a
// hand-written HTTP request cannot store an unbounded title or name.
const (
	maxTitleLen     = 120
	maxNameLen      = 120
	maxCandidates   = 100
	maxVoters       = 5000
	maxAdminPassLen = 256
)

// checkText validates a free-text field (title or display name). It rejects
// empty/oversized values and control characters, which keeps stored JSON,
// logs and HTML free of unexpected line breaks. html/template still escapes
// these values when they are rendered.
func checkText(field, value string, limit int) error {
	if strings.TrimSpace(value) == "" {
		return fmt.Errorf("%w: %s is required", ErrInvalidInput, field)
	}
	if utf8.RuneCountInString(value) > limit {
		return fmt.Errorf("%w: %s must be at most %d characters", ErrInvalidInput, field, limit)
	}
	for _, r := range value {
		if unicode.IsControl(r) {
			return fmt.Errorf("%w: %s must not contain control characters", ErrInvalidInput, field)
		}
	}
	return nil
}

// Service is the application layer. It holds the store and the in-memory
// admin session. A fresh process starts logged out.
type Service struct {
	st       *store.Store
	loggedIn bool
}

// New returns a Service backed by st.
func New(st *store.Store) *Service {
	return &Service{st: st}
}

// LoggedIn reports whether an administrator is authenticated in this process.
func (s *Service) LoggedIn() bool { return s.loggedIn }

// randomHex returns n cryptographically random bytes, hex-encoded.
// Ballot IDs come from crypto/rand, not math/rand: a predictable ballot ID
// would make replay slips easier.
func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generate random value: %w", err)
	}
	return hex.EncodeToString(b), nil
}

func normalizeID(s string) string {
	return strings.ToUpper(strings.TrimSpace(s))
}

// ---------------------------------------------------------------------------
// Load/save helpers
// ---------------------------------------------------------------------------

func (s *Service) loadElection() (*model.Election, error) {
	var el model.Election
	err := s.st.Load(fileElection, &el)
	if errors.Is(err, store.ErrNotFound) {
		return nil, ErrNoElection
	}
	if err != nil {
		return nil, err
	}
	return &el, nil
}

func (s *Service) saveElection(el *model.Election) error {
	return s.st.Save(fileElection, el)
}

func (s *Service) loadVoters() (*model.VoterList, error) {
	var vl model.VoterList
	err := s.st.Load(fileVoters, &vl)
	if errors.Is(err, store.ErrNotFound) {
		return &model.VoterList{}, nil
	}
	if err != nil {
		return nil, err
	}
	return &vl, nil
}

func (s *Service) saveVoters(vl *model.VoterList) error {
	return s.st.Save(fileVoters, vl)
}

func (s *Service) loadCandidates() (*model.CandidateList, error) {
	var cl model.CandidateList
	err := s.st.Load(fileCandidates, &cl)
	if errors.Is(err, store.ErrNotFound) {
		return &model.CandidateList{}, nil
	}
	if err != nil {
		return nil, err
	}
	return &cl, nil
}

func (s *Service) loadBallots() (*model.BallotList, error) {
	var bl model.BallotList
	err := s.st.Load(fileBallots, &bl)
	if errors.Is(err, store.ErrNotFound) {
		return &model.BallotList{}, nil
	}
	if err != nil {
		return nil, err
	}
	return &bl, nil
}

func (s *Service) saveBallots(bl *model.BallotList) error {
	return s.st.Save(fileBallots, bl)
}

// loadKeys loads the election's X25519 key pair.
//
// The private key is used in exactly one place: the tally. Casting a ballot
// needs only the public key.
func (s *Service) loadKeys() (*model.ElectionKeys, error) {
	var keys model.ElectionKeys
	err := s.st.Load(fileKeys, &keys)
	if errors.Is(err, store.ErrNotFound) {
		return nil, ErrKeysMissing
	}
	if err != nil {
		return nil, err
	}
	if keys.PublicKey == "" || keys.PrivateKey == "" ||
		keys.SigningPublicKey == "" || keys.SigningPrivateKey == "" {
		return nil, ErrKeysMissing
	}
	return &keys, nil
}

// DataDir returns the directory holding VOTARA's files. The security
// demonstrations use it to inspect and (temporarily) tamper with copies.
func (s *Service) DataDir() string { return s.st.Dir() }

// ---------------------------------------------------------------------------
// Small shared helpers
// ---------------------------------------------------------------------------

// findCandidate looks up a candidate in a frozen snapshot.
func findCandidate(candidates []model.Candidate, id string) (model.Candidate, bool) {
	id = normalizeID(id)
	for _, c := range candidates {
		if c.ID == id {
			return c, true
		}
	}
	return model.Candidate{}, false
}

func voterIndex(voters []model.Voter, userID string) int {
	userID = normalizeID(userID)
	for i, v := range voters {
		if v.UserID == userID {
			return i
		}
	}
	return -1
}

func nowUTC() time.Time { return time.Now().UTC() }
