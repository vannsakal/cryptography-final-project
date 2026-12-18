// Command votara is an educational electronic voting prototype.
//
// PHASE 2 SCOPE: election administration, voter/candidate management, a
// plaintext ballot flow, one-vote-per-voter, and JSON persistence. Ballot
// encryption and integrity protection arrive in Phases 3 and 4.
//
// This program is NOT suitable for real elections. See README.md.
package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"votara/internal/demo"
	"votara/internal/model"
	"votara/internal/store"
	"votara/internal/ui"
	"votara/internal/voting"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "votara:", err)
		os.Exit(1)
	}
}

// run owns the data lock for the lifetime of the CLI. Keeping the exit in
// main (rather than calling os.Exit here) lets the deferred Release run on
// every error path.
func run() error {
	dir := "data"
	if len(os.Args) > 1 && strings.TrimSpace(os.Args[1]) != "" {
		dir = os.Args[1]
	}

	st, err := store.New(dir)
	if err != nil {
		return err
	}

	lock, err := st.AcquireLock()
	if err != nil {
		return err
	}
	defer func() { _ = lock.Release() }()

	// Ctrl-C and SIGTERM bypass defers, so release the lock explicitly before
	// exiting. The CLI blocks on stdin, so the handler runs in a goroutine.
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sigCh)
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-sigCh:
			_ = lock.Release()
			os.Exit(130)
		case <-done:
		}
	}()

	app := &app{
		ui:  ui.New(os.Stdin, os.Stdout),
		svc: voting.New(st),
	}

	if err := app.run(); err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	return nil
}

type app struct {
	ui  *ui.UI
	svc *voting.Service
}

func (a *app) run() error {
	a.banner()
	a.menu()

	for {
		choice, err := a.ui.Prompt("Select [0-9, ?=menu]> ")
		if err != nil {
			return err
		}

		var opErr error
		switch choice {
		case "1":
			opErr = a.adminLogin()
		case "2":
			opErr = a.createElection()
		case "3":
			opErr = a.addCandidate()
		case "4":
			opErr = a.registerVoter()
		case "5":
			opErr = a.openElection()
		case "6":
			opErr = a.closeElection()
		case "7":
			opErr = a.castVote()
		case "8":
			opErr = a.showStatus()
		case "9":
			opErr = a.showResults()
		case "10":
			opErr = a.verifyElection()
		case "11":
			opErr = a.securityDemos()
		case "12":
			opErr = a.showAudit()
		case "13":
			ui.PrintSecuritySummary(a.ui)
		case "14":
			opErr = a.presentation()
		case "?":
			a.menu()
		case "0":
			a.ui.Info("Goodbye.")
			return nil
		case "":
			// empty line: just redraw the prompt
		default:
			a.ui.Alert("Unknown menu option " + choice)
		}

		if opErr != nil {
			return opErr
		}
	}
}

// report turns a domain error into a [BLOCKED] line. All errors returned by
// the voting service are refusals (not crashes), so this is the right tag.
func (a *app) report(err error) {
	a.ui.Blocked(err.Error())
}

// ---------------------------------------------------------------------------
// Admin
// ---------------------------------------------------------------------------

func (a *app) adminLogin() error {
	configured, err := a.svc.AdminConfigured()
	if err != nil {
		return err
	}

	if !configured {
		a.ui.Raw("")
		a.ui.Raw("No administrator is configured yet. Create one now.")
		pw, err := a.ui.Prompt("New admin password (min 8 chars): ")
		if err != nil {
			return err
		}
		confirm, err := a.ui.Prompt("Confirm password: ")
		if err != nil {
			return err
		}
		if pw != confirm {
			a.ui.Blocked("passwords do not match")
			return nil
		}
		if err := a.svc.SetupAdmin(pw); err != nil {
			a.report(err)
			return nil
		}
		a.ui.Pass("administrator account created")
	}

	pw, err := a.ui.Prompt("Admin password: ")
	if err != nil {
		return err
	}
	if err := a.svc.Login(pw); err != nil {
		a.report(err)
		return nil
	}
	a.ui.Pass("administrator authenticated")
	return nil
}

func (a *app) createElection() error {
	title, err := a.ui.Prompt("Election title: ")
	if err != nil {
		return err
	}

	el, err := a.svc.CreateElection(title)
	if err != nil {
		a.report(err)
		return nil
	}
	a.ui.Pass(fmt.Sprintf("election %s created (%s)", el.ID, el.Title))
	a.ui.Info("status: CREATED — add candidates, then open the election")
	return nil
}

func (a *app) addCandidate() error {
	id, err := a.ui.Prompt("Candidate ID (e.g. CAND01): ")
	if err != nil {
		return err
	}
	name, err := a.ui.Prompt("Candidate name: ")
	if err != nil {
		return err
	}

	c, err := a.svc.AddCandidate(id, name)
	if err != nil {
		a.report(err)
		return nil
	}
	a.ui.Pass(fmt.Sprintf("candidate %s (%s) added", c.ID, c.Name))
	return nil
}

func (a *app) registerVoter() error {
	userID, err := a.ui.Prompt("Voter User ID (e.g. USER001): ")
	if err != nil {
		return err
	}
	name, err := a.ui.Prompt("Voter name: ")
	if err != nil {
		return err
	}
	pin, err := a.ui.Prompt("Set voter PIN (min 4 chars): ")
	if err != nil {
		return err
	}

	v, err := a.svc.RegisterVoter(userID, name, pin)
	if err != nil {
		a.report(err)
		return nil
	}
	a.ui.Pass(fmt.Sprintf("voter %s (%s) registered", v.UserID, v.Name))
	a.ui.Info("status: NOT VOTED")
	return nil
}

func (a *app) openElection() error {
	el, err := a.svc.OpenElection()
	if err != nil {
		a.report(err)
		return nil
	}
	a.ui.Pass("election opened — the candidate list is now frozen")
	a.ui.Raw("")
	printElectionStatus(a.ui, el, a.svc)
	return nil
}

func (a *app) closeElection() error {
	el, err := a.svc.CloseElection()
	if err != nil {
		a.report(err)
		return nil
	}
	a.ui.Pass("election closed — no further votes will be accepted")
	a.ui.Raw("")
	printElectionStatus(a.ui, el, a.svc)
	return nil
}

// ---------------------------------------------------------------------------
// Voting
// ---------------------------------------------------------------------------

func (a *app) castVote() error {
	el, err := a.svc.Status()
	if err != nil {
		a.report(err)
		return nil
	}
	if el.Status != model.StatusOpen {
		if el.Status == model.StatusClosed {
			a.ui.Blocked(voting.ErrElectionClosed.Error())
		} else {
			a.ui.Blocked(voting.ErrElectionNotOpen.Error())
		}
		return nil
	}

	userID, err := a.ui.Prompt("Voter User ID: ")
	if err != nil {
		return err
	}
	pin, err := a.ui.Prompt("Voter PIN: ")
	if err != nil {
		return err
	}

	// Steps 2-4 of the voting workflow: eligibility, open status, duplicate
	// check. Only after these pass is the candidate list displayed.
	voter, err := a.svc.CheckVoter(userID, pin)
	if err != nil {
		a.report(err)
		return nil
	}
	a.ui.Pass(fmt.Sprintf("voter %s authorised", voter.UserID))

	candidates, err := a.svc.Candidates()
	if err != nil {
		return err
	}
	a.ui.Raw("")
	a.ui.Raw("  Available candidates:")
	for _, c := range candidates {
		a.ui.Raw("    %-8s %s", c.ID, c.Name)
	}
	a.ui.Raw("")

	choice, err := a.ui.Prompt("Select candidate ID: ")
	if err != nil {
		return err
	}

	ballot, err := a.svc.CastVote(userID, pin, choice)
	if err != nil {
		a.report(err)
		return nil
	}

	a.ui.Pass("ballot encrypted with the election public key")
	a.ui.Pass("vote accepted — one vote recorded")
	a.ui.Info("ballot receipt: " + ballot.BallotID)
	a.ui.Info("the ballot record contains no voter ID and no plaintext candidate")
	a.ui.Info("identity and encrypted ballot are stored separately")
	return nil
}

// ---------------------------------------------------------------------------
// Status and results
// ---------------------------------------------------------------------------

func (a *app) showStatus() error {
	el, err := a.svc.Status()
	if err != nil {
		a.report(err)
		return nil
	}
	printElectionStatus(a.ui, el, a.svc)
	return nil
}

func printElectionStatus(u *ui.UI, el *model.Election, svc *voting.Service) {
	u.Raw("ELECTION STATUS: %s", el.Status)
	u.Raw("  ID:    %s", el.ID)
	u.Raw("  Title: %s", el.Title)

	candidates, err := svc.Candidates()
	if err == nil && len(candidates) > 0 {
		u.Raw("  Candidates:")
		for _, c := range candidates {
			u.Raw("    %-8s %s", c.ID, c.Name)
		}
	}

	voters, ballots, err := svc.Counts()
	if err == nil {
		u.Raw("  Registered voters: %d", voters)
		u.Raw("  Ballots cast:      %d", ballots)
	}
}

func (a *app) showResults() error {
	el, err := a.svc.Status()
	if err != nil {
		a.report(err)
		return nil
	}
	if el.Status != model.StatusClosed {
		a.report(voting.ErrNotClosedForTally)
		return nil
	}

	result, err := a.svc.Tally()
	if err != nil {
		a.report(err)
		return nil
	}

	a.ui.Raw("")
	a.ui.Raw("ELECTION RESULTS — %s", el.Title)
	a.ui.Raw("--------------------------------------------------")
	for _, c := range el.Candidates {
		a.ui.Raw("  %-8s %-24s %d", c.ID, c.Name, result.Counts[c.ID])
	}
	a.ui.Raw("--------------------------------------------------")
	a.ui.Raw("  Accepted ballots: %d", result.Accepted)
	if result.Invalid > 0 {
		a.ui.Alert(fmt.Sprintf("%d ballot(s) were invalid and excluded", result.Invalid))
	}
	a.ui.Raw("")
	a.ui.Info("Ballots were decrypted with the election private key at tally time.")
	a.ui.Info("Only aggregate counts are shown; no ballot is linked to a voter.")
	return nil
}

// ---------------------------------------------------------------------------
// Verification, audit and demonstrations
// ---------------------------------------------------------------------------

func (a *app) verifyElection() error {
	report, err := a.svc.Verify()
	if err != nil {
		return err
	}
	ui.PrintVerification(a.ui, report)
	return nil
}

func (a *app) showAudit() error {
	events, err := a.svc.AuditEvents()
	if err != nil {
		a.report(err)
		return nil
	}

	a.ui.Raw("")
	a.ui.Raw("AUDIT LOG (%d events)", len(events))
	a.ui.Raw("--------------------------------------------------------------")
	for _, ev := range events {
		a.ui.Raw("  #%-3d %-25s %-10s %s", ev.Seq, ev.Type, ev.Actor, ev.Details)
	}
	a.ui.Raw("--------------------------------------------------------------")
	a.ui.Info("Vote events name the voter but never the candidate.")
	return nil
}

func (a *app) securityDemos() error {
	demos := demo.New(a.svc, a.ui)

	for {
		a.ui.Raw("")
		a.ui.Raw("SECURITY DEMONSTRATIONS")
		a.ui.Raw(" [1] Duplicate Voting Attack")
		a.ui.Raw(" [2] Replay Attack")
		a.ui.Raw(" [3] Invalid Ballot Injection")
		a.ui.Raw(" [4] Ballot Record Tampering")
		a.ui.Raw(" [5] Audit Log Tampering")
		a.ui.Raw(" [6] Full Election Verification")
		a.ui.Raw(" [7] Return")
		a.ui.Note("1-3 need an OPEN election; 4-6 need a CLOSED election.")

		choice, err := a.ui.Prompt("Demo> ")
		if err != nil {
			return err
		}

		switch choice {
		case "1":
			err = demos.Duplicate()
		case "2":
			err = demos.Replay()
		case "3":
			err = demos.InvalidBallot()
		case "4":
			err = demos.TamperBallot()
		case "5":
			err = demos.TamperAudit()
		case "6":
			err = demos.Verify()
		case "7":
			return nil
		case "":
			// redraw
		default:
			a.ui.Alert("Unknown demo option " + choice)
		}
		if err != nil {
			return err
		}
	}
}

// presentation runs the guided ten-step demo in its own temporary data
// directory, so the real election is never touched.
func (a *app) presentation() error {
	dir, err := os.MkdirTemp("", "votara-presentation-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(dir) }()

	st, err := store.New(dir)
	if err != nil {
		return err
	}
	lock, err := st.AcquireLock()
	if err != nil {
		return err
	}
	defer func() { _ = lock.Release() }()

	demos := demo.New(voting.New(st), a.ui)
	return demos.Presentation()
}

// ---------------------------------------------------------------------------
// Menus
// ---------------------------------------------------------------------------

func (a *app) banner() {
	a.ui.Raw("")
	a.ui.Raw("  VOTARA — Privacy-Preserving and Verifiable E-Voting System")
	a.ui.Raw("  Educational prototype · Phase 5 (presentation) · NOT for real elections")
	a.ui.Raw("")
}

func (a *app) menu() {
	session := "INACTIVE"
	if a.svc.LoggedIn() {
		session = "ACTIVE"
	}

	a.ui.Raw("")
	a.ui.Raw("==================== MENU ====================")
	a.ui.Raw(" Admin session: %s", session)
	a.ui.Raw("----------------------------------------------")
	a.ui.Raw(" [1] Admin login / first-run setup")
	a.ui.Raw(" [2] Create election                (admin)")
	a.ui.Raw(" [3] Add candidate                  (admin)")
	a.ui.Raw(" [4] Register voter                 (admin)")
	a.ui.Raw(" [5] Open election                  (admin)")
	a.ui.Raw(" [6] Close election                 (admin)")
	a.ui.Raw(" [7] Cast a vote")
	a.ui.Raw(" [8] Show election status")
	a.ui.Raw(" [9] Show results")
	a.ui.Raw(" [10] Verify election")
	a.ui.Raw(" [11] Security demonstrations")
	a.ui.Raw(" [12] Show audit log              (admin)")
	a.ui.Raw(" [13] Security summary")
	a.ui.Raw(" [14] Presentation demo            (isolated)")
	a.ui.Raw(" [0] Exit")
	a.ui.Raw("----------------------------------------------")
	a.ui.Raw(" Type ? at any time to show this menu again.")
}
