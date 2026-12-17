// Package demo contains VOTARA's presentation layer: the security
// demonstrations and the guided end-to-end presentation flow.
//
// The demonstrations use the real Phase 2-4 mechanisms. They do not contain
// any cryptography themselves. Tampering demonstrations modify the real data
// file, prove that verification detects it, and then restore the original
// bytes.
package demo

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"votara/internal/model"
	"votara/internal/ui"
	"votara/internal/voting"
)

// Demos runs the security demonstrations against a live Service.
type Demos struct {
	svc *voting.Service
	ui  *ui.UI
}

// New returns a Demos for the given service.
func New(svc *voting.Service, u *ui.UI) *Demos {
	return &Demos{svc: svc, ui: u}
}

// attack prints the standard presentation header.
func (d *Demos) attack(title, goal, defense string) {
	d.ui.Raw("")
	d.ui.Raw("=== %s ===", title)
	d.ui.Raw("Goal:    %s", goal)
	d.ui.Raw("Defense: %s", defense)
}

// ---------------------------------------------------------------------------
// 1. Duplicate voting
// ---------------------------------------------------------------------------

// Duplicate prompts for a voter and runs the duplicate-voting demonstration.
func (d *Demos) Duplicate() error {
	userID, err := d.ui.Prompt("Voter User ID: ")
	if err != nil {
		return err
	}
	pin, err := d.ui.Prompt("Voter PIN: ")
	if err != nil {
		return err
	}
	return d.DuplicateScripted(userID, pin, "")
}

// DuplicateScripted runs the same demonstration without prompting, for the
// guided presentation flow. An empty candidateID means "ask only if this
// voter has not voted yet" (the presentation always casts the first vote in
// its own step, so it never prompts).
func (d *Demos) DuplicateScripted(userID, pin, candidateID string) error {
	d.attack("DUPLICATE VOTING ATTACK",
		"make one voter cast more than one vote.",
		"one-vote-per-voter tracking in voters.json.")

	el, err := d.svc.Status()
	if err != nil {
		d.ui.Blocked(err.Error())
		return nil
	}
	if el.Status != model.StatusOpen {
		d.ui.Blocked("Election must be OPEN for this demonstration.")
		return nil
	}

	_, err = d.svc.CheckVoter(userID, pin)
	switch {
	case err == nil:
		// The voter has not voted yet: cast the first ballot as setup.
		if candidateID == "" {
			candidates, cerr := d.svc.Candidates()
			if cerr != nil {
				return cerr
			}
			d.ui.Note("This voter has not voted yet. Choose a candidate for the first ballot:")
			for _, c := range candidates {
				d.ui.Raw("    %-8s %s", c.ID, c.Name)
			}
			candidateID, err = d.ui.Prompt("Candidate ID: ")
			if err != nil {
				return err
			}
		}
		ballot, cerr := d.svc.CastVote(userID, pin, candidateID)
		if cerr != nil {
			d.ui.Blocked(cerr.Error())
			return nil
		}
		d.ui.Pass("First ballot accepted (setup for the attack)")
		d.ui.Info("ballot receipt: " + ballot.BallotID)
	case errors.Is(err, voting.ErrDuplicateVote):
		d.ui.Note("This voter has already voted; attempting a second ballot.")
	default:
		d.ui.Blocked(err.Error())
		return nil
	}

	// The attack: try to vote again.
	if _, err := d.svc.CastVote(userID, pin, candidateID); err != nil {
		if errors.Is(err, voting.ErrDuplicateVote) {
			d.ui.Blocked("Duplicate vote detected.")
			d.ui.Note("The voter's has_voted flag was already set, so the second ballot never reached the ballot box.")
			return nil
		}
		d.ui.Blocked(err.Error())
		return nil
	}

	d.ui.Alert("Duplicate vote was accepted (unexpected)")
	return nil
}

// ---------------------------------------------------------------------------
// 2. Replay
// ---------------------------------------------------------------------------

// Replay demonstrates resubmitting a captured ballot record.
func (d *Demos) Replay() error {
	d.attack("REPLAY ATTACK",
		"get the same ballot counted twice.",
		"an accepted-BallotID set plus signature validation.")

	el, err := d.svc.Status()
	if err != nil {
		d.ui.Blocked(err.Error())
		return nil
	}
	if el.Status != model.StatusOpen {
		d.ui.Blocked("Election must be OPEN with at least one cast ballot.")
		return nil
	}

	ballots, err := d.svc.Ballots()
	if err != nil {
		return err
	}
	if len(ballots) == 0 {
		d.ui.Blocked("No ballots yet: cast a vote first.")
		return nil
	}

	captured := ballots[len(ballots)-1]
	d.ui.Note("Resubmitting captured ballot " + captured.BallotID)

	err = d.svc.SubmitBallot(captured)
	if errors.Is(err, voting.ErrReplay) {
		d.ui.Blocked("Replay attack detected.")
		d.ui.Note("The record is valid, but its BallotID is already in the ballot box.")
		return nil
	}
	if err != nil {
		d.ui.Blocked(err.Error())
		return nil
	}

	d.ui.Alert("Replay was accepted (unexpected)")
	return nil
}

// ---------------------------------------------------------------------------
// 3. Invalid ballot
// ---------------------------------------------------------------------------

// InvalidBallot submits a structurally plausible but forged record.
func (d *Demos) InvalidBallot() error {
	d.attack("INVALID BALLOT INJECTION",
		"get a forged ballot into the ballot box.",
		"Ed25519 signature verification before storage.")

	el, err := d.svc.Status()
	if err != nil {
		d.ui.Blocked(err.Error())
		return nil
	}
	if el.Status != model.StatusOpen {
		d.ui.Blocked("Election must be OPEN to attempt a submission.")
		return nil
	}

	forged := model.Ballot{
		BallotID:     strings.Repeat("f", 32),
		ElectionID:   el.ID,
		EphemeralPub: base64.StdEncoding.EncodeToString(make([]byte, 32)),
		Nonce:        base64.StdEncoding.EncodeToString(make([]byte, 12)),
		Ciphertext:   base64.StdEncoding.EncodeToString(make([]byte, 32)),
		CastAt:       time.Now().UTC(),
		Signature:    base64.StdEncoding.EncodeToString(make([]byte, 64)),
	}

	d.ui.Note("Submitting a forged record with an invalid signature.")
	err = d.svc.SubmitBallot(forged)
	if err != nil {
		d.ui.Blocked("Invalid ballot rejected.")
		d.ui.Note("The signature check runs before the record can reach the ballot box.")
		return nil
	}

	d.ui.Alert("Forged ballot was accepted (unexpected)")
	return nil
}

// ---------------------------------------------------------------------------
// 4. Ballot record tampering
// ---------------------------------------------------------------------------

// TamperBallot flips one bit of a stored ciphertext, runs verification, and
// restores the original file afterwards.
func (d *Demos) TamperBallot() error {
	d.attack("BALLOT RECORD TAMPERING",
		"change a stored vote and still have it counted.",
		"Ed25519 record signatures plus AES-GCM authentication.")

	el, err := d.svc.Status()
	if err != nil {
		d.ui.Blocked(err.Error())
		return nil
	}
	if el.Status != model.StatusClosed {
		d.ui.Blocked("Close the election first: verification requires a CLOSED election.")
		return nil
	}

	path := filepath.Join(d.svc.DataDir(), "ballots.json")
	original, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	restore := func() { _ = os.WriteFile(path, original, 0o600) }
	defer restore()

	var list model.BallotList
	if err := json.Unmarshal(original, &list); err != nil {
		return err
	}
	if len(list.Ballots) == 0 {
		d.ui.Blocked("No ballots stored.")
		return nil
	}

	ciphertext, err := base64.StdEncoding.DecodeString(list.Ballots[0].Ciphertext)
	if err != nil {
		return err
	}
	ciphertext[len(ciphertext)-1] ^= 0xff
	list.Ballots[0].Ciphertext = base64.StdEncoding.EncodeToString(ciphertext)

	tampered, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(path, append(tampered, '\n'), 0o600); err != nil {
		return err
	}
	d.ui.Note("Changed one bit in the ciphertext of ballot " + list.Ballots[0].BallotID)

	report, verifyErr := d.svc.Verify()
	restore()
	if verifyErr != nil {
		return verifyErr
	}

	ui.PrintVerificationFailures(d.ui, report)
	d.ui.Alert("Ballot integrity check failed")
	d.ui.Fail("Election verification failed")
	d.ui.Note("Original ballots.json restored; the election is unchanged.")
	return nil
}

// ---------------------------------------------------------------------------
// 5. Audit log tampering
// ---------------------------------------------------------------------------

// TamperAudit edits one audit event, runs verification, then restores the
// original audit file.
func (d *Demos) TamperAudit() error {
	d.attack("AUDIT LOG TAMPERING",
		"hide or change a security event.",
		"SHA-256 hash chain over every audit event.")

	el, err := d.svc.Status()
	if err != nil {
		d.ui.Blocked(err.Error())
		return nil
	}
	if el.Status != model.StatusClosed {
		d.ui.Blocked("Close the election first: verification requires a CLOSED election.")
		return nil
	}

	path := filepath.Join(d.svc.DataDir(), "audit.json")
	original, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	restore := func() { _ = os.WriteFile(path, original, 0o600) }
	defer restore()

	var log model.AuditLog
	if err := json.Unmarshal(original, &log); err != nil {
		return err
	}
	if len(log.Events) == 0 {
		d.ui.Blocked("Audit log is empty.")
		return nil
	}

	index := len(log.Events) - 1
	old := log.Events[index].Details
	log.Events[index].Details = "tampered audit entry"

	tampered, err := json.MarshalIndent(log, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(path, append(tampered, '\n'), 0o600); err != nil {
		return err
	}
	d.ui.Note("Changed the details of audit event #" + strconv.Itoa(log.Events[index].Seq) + " (was: " + old + ")")

	report, verifyErr := d.svc.Verify()
	restore()
	if verifyErr != nil {
		return verifyErr
	}

	ui.PrintVerificationFailures(d.ui, report)
	d.ui.Alert("Audit chain integrity failed")
	d.ui.Fail("Election verification failed")
	d.ui.Note("Original audit.json restored; the election is unchanged.")
	return nil
}

// ---------------------------------------------------------------------------
// 6. Full verification
// ---------------------------------------------------------------------------

// Verify runs and prints the complete verification report.
func (d *Demos) Verify() error {
	report, err := d.svc.Verify()
	if err != nil {
		return err
	}
	ui.PrintVerification(d.ui, report)
	return nil
}
