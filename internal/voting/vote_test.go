package voting

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"votara/internal/model"
	"votara/internal/store"
)

const (
	testAdminPassword = "admin-password-1"
	testPIN           = "4321"
)

// newTestService builds a Service over a throwaway data directory.
func newTestService(t *testing.T) (*Service, string) {
	t.Helper()
	dir := t.TempDir()
	st, err := store.New(dir)
	if err != nil {
		t.Fatalf("store.New: %v", err)
	}
	return New(st), dir
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func mustErr(t *testing.T, got, want error) {
	t.Helper()
	if !errors.Is(got, want) {
		t.Fatalf("got error %v, want %v", got, want)
	}
}

// readyService returns a service with a logged-in admin, a CREATED election
// with two candidates, and one registered voter (USER001 / PIN 4321).
func readyService(t *testing.T) (*Service, string) {
	t.Helper()
	svc, dir := newTestService(t)

	must(t, svc.SetupAdmin(testAdminPassword))
	must(t, svc.Login(testAdminPassword))

	_, err := svc.CreateElection("Student Union Election")
	must(t, err)
	_, err = svc.AddCandidate("CAND01", "Alice")
	must(t, err)
	_, err = svc.AddCandidate("CAND02", "Bob")
	must(t, err)
	_, err = svc.RegisterVoter("USER001", "Voter One", testPIN)
	must(t, err)

	return svc, dir
}

// openService is readyService with the election opened.
func openService(t *testing.T) (*Service, string) {
	t.Helper()
	svc, dir := readyService(t)
	_, err := svc.OpenElection()
	must(t, err)
	return svc, dir
}

// ---------------------------------------------------------------------------
// Admin authentication
// ---------------------------------------------------------------------------

func TestAdminAuthRequired(t *testing.T) {
	svc, _ := newTestService(t)

	_, err := svc.CreateElection("X")
	mustErr(t, err, ErrNotAdmin)

	_, err = svc.AddCandidate("CAND01", "Alice")
	mustErr(t, err, ErrNotAdmin)

	_, err = svc.RegisterVoter("USER001", "Alice", "1234")
	mustErr(t, err, ErrNotAdmin)

	_, err = svc.OpenElection()
	mustErr(t, err, ErrNotAdmin)
}

func TestAdminSetupOnceAndLogin(t *testing.T) {
	svc, _ := newTestService(t)

	configured, err := svc.AdminConfigured()
	must(t, err)
	if configured {
		t.Fatal("a fresh store must not have an administrator")
	}

	must(t, svc.SetupAdmin(testAdminPassword))

	// A second setup must not silently overwrite the first account.
	mustErr(t, svc.SetupAdmin("another-password"), ErrAdminExists)

	mustErr(t, svc.Login("wrong-password"), ErrBadAdminPassword)
	if svc.LoggedIn() {
		t.Fatal("session started after a failed login")
	}

	must(t, svc.Login(testAdminPassword))
	if !svc.LoggedIn() {
		t.Fatal("session not started after a successful login")
	}

	svc.Logout()
	if svc.LoggedIn() {
		t.Fatal("session still active after Logout")
	}
}

func TestAdminPasswordMinimumLength(t *testing.T) {
	svc, _ := newTestService(t)
	err := svc.SetupAdmin("short")
	mustErr(t, err, ErrInvalidInput)
}

// ---------------------------------------------------------------------------
// Election lifecycle
// ---------------------------------------------------------------------------

func TestElectionLifecycle(t *testing.T) {
	svc, _ := readyService(t)

	el, err := svc.Status()
	must(t, err)
	if el.Status != model.StatusCreated {
		t.Fatalf("status = %s, want CREATED", el.Status)
	}

	el, err = svc.OpenElection()
	must(t, err)
	if el.Status != model.StatusOpen {
		t.Fatalf("status = %s, want OPEN", el.Status)
	}
	if len(el.Candidates) != 2 {
		t.Fatalf("frozen candidate snapshot has %d entries, want 2", len(el.Candidates))
	}

	el, err = svc.CloseElection()
	must(t, err)
	if el.Status != model.StatusClosed {
		t.Fatalf("status = %s, want CLOSED", el.Status)
	}

	_, err = svc.CloseElection()
	mustErr(t, err, ErrInvalidState)
}

func TestOpenRequiresCandidate(t *testing.T) {
	svc, _ := newTestService(t)
	must(t, svc.SetupAdmin(testAdminPassword))
	must(t, svc.Login(testAdminPassword))
	_, err := svc.CreateElection("Empty Election")
	must(t, err)

	_, err = svc.OpenElection()
	mustErr(t, err, ErrNoCandidates)
}

func TestCandidatesFrozenAfterOpen(t *testing.T) {
	svc, _ := openService(t)

	_, err := svc.AddCandidate("CAND03", "Carol")
	mustErr(t, err, ErrElectionLocked)

	candidates, err := svc.Candidates()
	must(t, err)
	if len(candidates) != 2 {
		t.Fatalf("candidate list changed after open: %d entries", len(candidates))
	}
}

func TestDuplicateCandidateRejected(t *testing.T) {
	svc, _ := readyService(t)

	_, err := svc.AddCandidate("CAND01", "Someone Else")
	mustErr(t, err, ErrInvalidInput)
}

func TestInvalidCandidateIDRejected(t *testing.T) {
	svc, _ := readyService(t)

	_, err := svc.AddCandidate("has space", "X")
	mustErr(t, err, ErrInvalidInput)
}

// ---------------------------------------------------------------------------
// Voter registration
// ---------------------------------------------------------------------------

func TestDuplicateVoterRejected(t *testing.T) {
	svc, _ := readyService(t)

	_, err := svc.RegisterVoter("USER001", "Impostor", "9999")
	mustErr(t, err, ErrInvalidInput)
}

func TestListVotersDoesNotExposeHashes(t *testing.T) {
	svc, _ := readyService(t)

	voters, err := svc.ListVoters()
	must(t, err)
	if len(voters) != 1 {
		t.Fatalf("got %d voters, want 1", len(voters))
	}
	if voters[0].PinHash.Hash != "" || voters[0].PinHash.Salt != "" {
		t.Fatal("ListVoters leaked a PIN hash")
	}
}

// ---------------------------------------------------------------------------
// Voting
// ---------------------------------------------------------------------------

func TestCastValidVote(t *testing.T) {
	svc, _ := openService(t)

	ballot, err := svc.CastVote("USER001", testPIN, "CAND01")
	must(t, err)
	if len(ballot.BallotID) != 32 {
		t.Fatalf("ballot ID %q is not 32 hex characters", ballot.BallotID)
	}
	if ballot.ElectionID != electionID {
		t.Fatalf("election ID = %q", ballot.ElectionID)
	}

	voters, ballots, err := svc.Counts()
	must(t, err)
	if voters != 1 || ballots != 1 {
		t.Fatalf("counts = %d voters / %d ballots, want 1/1", voters, ballots)
	}

	list, err := svc.ListVoters()
	must(t, err)
	if !list[0].HasVoted {
		t.Fatal("voter was not marked as having voted")
	}
}

func TestCheckVoterReturnsNoHash(t *testing.T) {
	svc, _ := openService(t)

	v, err := svc.CheckVoter("USER001", testPIN)
	must(t, err)
	if v.PinHash.Hash != "" {
		t.Fatal("CheckVoter returned a PIN hash")
	}
}

func TestUnknownVoterRejected(t *testing.T) {
	svc, _ := openService(t)

	_, err := svc.CastVote("USER999", testPIN, "CAND01")
	mustErr(t, err, ErrUnknownVoter)
}

func TestWrongPINRejected(t *testing.T) {
	svc, _ := openService(t)

	_, err := svc.CastVote("USER001", "0000", "CAND01")
	mustErr(t, err, ErrBadPIN)

	_, ballots, err := svc.Counts()
	must(t, err)
	if ballots != 0 {
		t.Fatalf("%d ballots stored after a failed PIN check, want 0", ballots)
	}
}

func TestDuplicateVoteBlocked(t *testing.T) {
	svc, _ := openService(t)

	_, err := svc.CastVote("USER001", testPIN, "CAND01")
	must(t, err)

	_, err = svc.CastVote("USER001", testPIN, "CAND02")
	mustErr(t, err, ErrDuplicateVote)

	_, ballots, err := svc.Counts()
	must(t, err)
	if ballots != 1 {
		t.Fatalf("%d ballots stored, want 1", ballots)
	}
}

func TestInvalidCandidateRejected(t *testing.T) {
	svc, _ := openService(t)

	_, err := svc.CastVote("USER001", testPIN, "CAND99")
	mustErr(t, err, ErrUnknownCandidate)

	// A rejected candidate must not burn the voter's only vote.
	list, err := svc.ListVoters()
	must(t, err)
	if list[0].HasVoted {
		t.Fatal("voter was marked as voted after an invalid candidate was rejected")
	}

	_, ballots, err := svc.Counts()
	must(t, err)
	if ballots != 0 {
		t.Fatalf("%d ballots stored, want 0", ballots)
	}
}

func TestVotingBeforeOpenRejected(t *testing.T) {
	svc, _ := readyService(t)

	_, err := svc.CastVote("USER001", testPIN, "CAND01")
	mustErr(t, err, ErrElectionNotOpen)
}

func TestVotingAfterCloseRejected(t *testing.T) {
	svc, _ := openService(t)
	_, err := svc.CloseElection()
	must(t, err)

	_, err = svc.CastVote("USER001", testPIN, "CAND01")
	mustErr(t, err, ErrElectionClosed)
}

func TestBallotIDsAreUnique(t *testing.T) {
	svc, _ := openService(t)
	_, err := svc.RegisterVoter("USER002", "Voter Two", testPIN)
	must(t, err)

	a, err := svc.CastVote("USER001", testPIN, "CAND01")
	must(t, err)
	b, err := svc.CastVote("USER002", testPIN, "CAND02")
	must(t, err)

	if a.BallotID == b.BallotID {
		t.Fatal("two ballots received the same ID")
	}
}

// ---------------------------------------------------------------------------
// Privacy invariant
// ---------------------------------------------------------------------------

// TestBallotStoreHasNoVoterIdentity is the Phase 2 privacy check: the ballot
// file must contain no voter identifier at all. (In Phase 2 the candidate is
// still plaintext; Phase 3 encrypts it. Neither phase stores the link.)
func TestBallotStoreHasNoVoterIdentity(t *testing.T) {
	svc, dir := openService(t)

	_, err := svc.CastVote("USER001", testPIN, "CAND01")
	must(t, err)

	raw, err := os.ReadFile(filepath.Join(dir, "ballots.json"))
	must(t, err)

	body := string(raw)
	for _, secret := range []string{"USER001", "Voter One"} {
		if strings.Contains(body, secret) {
			t.Fatalf("ballots.json contains voter identity %q:\n%s", secret, body)
		}
	}
}

// ---------------------------------------------------------------------------
// Tally
// ---------------------------------------------------------------------------

func TestTallyCountsValidBallots(t *testing.T) {
	svc, _ := openService(t)
	_, err := svc.RegisterVoter("USER002", "Voter Two", testPIN)
	must(t, err)
	_, err = svc.RegisterVoter("USER003", "Voter Three", testPIN)
	must(t, err)

	_, err = svc.CastVote("USER001", testPIN, "CAND01")
	must(t, err)
	_, err = svc.CastVote("USER002", testPIN, "CAND01")
	must(t, err)
	_, err = svc.CastVote("USER003", testPIN, "CAND02")
	must(t, err)

	_, err = svc.CloseElection()
	must(t, err)

	result, err := svc.Tally()
	must(t, err)

	if result.Counts["CAND01"] != 2 || result.Counts["CAND02"] != 1 {
		t.Fatalf("counts = %+v, want CAND01=2 CAND02=1", result.Counts)
	}
	if result.Accepted != 3 || result.Invalid != 0 {
		t.Fatalf("accepted=%d invalid=%d, want 3/0", result.Accepted, result.Invalid)
	}
}

func TestTallyRequiresClosedElection(t *testing.T) {
	svc, _ := openService(t)
	_, err := svc.Tally()
	mustErr(t, err, ErrNotClosedForTally)
}

func TestTallyIncludesZeroVoteCandidates(t *testing.T) {
	svc, _ := openService(t)
	_, err := svc.CastVote("USER001", testPIN, "CAND02")
	must(t, err)
	_, err = svc.CloseElection()
	must(t, err)

	result, err := svc.Tally()
	must(t, err)
	if _, ok := result.Counts["CAND01"]; !ok {
		t.Fatal("candidate with zero votes is missing from the results")
	}
	if result.Counts["CAND01"] != 0 {
		t.Fatalf("CAND01 = %d, want 0", result.Counts["CAND01"])
	}
}

// ---------------------------------------------------------------------------
// Persistence
// ---------------------------------------------------------------------------

func TestStateSurvivesRestart(t *testing.T) {
	svc, dir := openService(t)
	_, err := svc.CastVote("USER001", testPIN, "CAND01")
	must(t, err)
	_, err = svc.CloseElection()
	must(t, err)

	// Simulate a process restart: a brand-new Service over the same directory.
	st, err := store.New(dir)
	must(t, err)
	restarted := New(st)

	if restarted.LoggedIn() {
		t.Fatal("a restarted process must start logged out")
	}

	el, err := restarted.Status()
	must(t, err)
	if el.Status != model.StatusClosed {
		t.Fatalf("status after restart = %s, want CLOSED", el.Status)
	}

	result, err := restarted.Tally()
	must(t, err)
	if result.Counts["CAND01"] != 1 {
		t.Fatalf("CAND01 = %d after restart, want 1", result.Counts["CAND01"])
	}

	// Admin login must still work against the persisted hash.
	must(t, restarted.Login(testAdminPassword))
}

// ---------------------------------------------------------------------------
// Server-side input limits
// ---------------------------------------------------------------------------

func TestOversizedTextInputsRejected(t *testing.T) {
	svc, _ := newTestService(t)
	must(t, svc.SetupAdmin(testAdminPassword))
	must(t, svc.Login(testAdminPassword))

	long := strings.Repeat("a", 500)
	if _, err := svc.CreateElection(long); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("oversized election title: got %v, want ErrInvalidInput", err)
	}

	_, err := svc.CreateElection("Valid Title")
	must(t, err)

	if _, err := svc.AddCandidate("CAND01", long); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("oversized candidate name: got %v, want ErrInvalidInput", err)
	}
	if _, err := svc.RegisterVoter("USER001", long, testPIN); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("oversized voter name: got %v, want ErrInvalidInput", err)
	}
}

func TestControlCharactersRejectedInNames(t *testing.T) {
	svc, _ := readyService(t)

	if _, err := svc.AddCandidate("CAND03", "Alice\nBob"); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("candidate name with newline: got %v, want ErrInvalidInput", err)
	}
	if _, err := svc.RegisterVoter("USER002", "Voter\tTwo", testPIN); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("voter name with tab: got %v, want ErrInvalidInput", err)
	}
}

func TestOversizedAdminPasswordRejected(t *testing.T) {
	svc, _ := newTestService(t)
	long := strings.Repeat("p", 5000)
	if err := svc.SetupAdmin(long); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("oversized setup password: got %v, want ErrInvalidInput", err)
	}
}

func TestOversizedPINRejectedBeforeHashing(t *testing.T) {
	svc, _ := openService(t)

	_, err := svc.CheckVoter("USER001", strings.Repeat("9", 1000))
	mustErr(t, err, ErrBadPIN)

	_, err = svc.CastVote("USER001", strings.Repeat("9", 1000), "CAND01")
	mustErr(t, err, ErrBadPIN)

	_, ballots, err := svc.Counts()
	must(t, err)
	if ballots != 0 {
		t.Fatalf("%d ballots stored after an oversized PIN, want 0", ballots)
	}
}

func TestOversizedCandidateSelectionIsNotEchoed(t *testing.T) {
	svc, _ := openService(t)
	huge := strings.Repeat("X", 5000)

	_, err := svc.CastVote("USER001", testPIN, huge)
	mustErr(t, err, ErrUnknownCandidate)
	if strings.Contains(err.Error(), huge) {
		t.Fatal("rejected candidate error echoed unbounded user input")
	}

	// The voter's vote must not be consumed by a malformed selection.
	list, err := svc.ListVoters()
	must(t, err)
	if list[0].HasVoted {
		t.Fatal("malformed candidate selection consumed the voter's vote")
	}
}

func TestCredentialErrorsNameTheIncorrectCredential(t *testing.T) {
	svc, _ := openService(t)

	// Unknown User ID, even with an invalid-length PIN, must report the ID.
	_, err := svc.CheckVoter("USER999", testPIN)
	if !errors.Is(err, ErrUnknownVoter) || err.Error() != "Incorrect User ID" {
		t.Fatalf("unknown user: got %v, want %q", err, "Incorrect User ID")
	}
	_, err = svc.CheckVoter("USER999", "x")
	if !errors.Is(err, ErrUnknownVoter) || err.Error() != "Incorrect User ID" {
		t.Fatalf("unknown user with short PIN: got %v, want %q", err, "Incorrect User ID")
	}

	// Known User ID with the wrong PIN must report the PIN.
	_, err = svc.CheckVoter("USER001", "0000")
	if !errors.Is(err, ErrBadPIN) || err.Error() != "Incorrect PIN" {
		t.Fatalf("wrong PIN: got %v, want %q", err, "Incorrect PIN")
	}

	// A valid PIN still works.
	if _, err := svc.CheckVoter("USER001", testPIN); err != nil {
		t.Fatalf("valid credentials rejected: %v", err)
	}
}
