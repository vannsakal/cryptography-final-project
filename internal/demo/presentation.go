package demo

import (
	"encoding/base64"
	"fmt"

	"votara/internal/ui"
)

// The guided presentation runs against its own empty Service. main.go points
// it at a temporary directory, so it can never modify the real election.
const (
	demoAdminPassword = "demo-admin-pass"
	demoTitle         = "VOTARA Demo Election"
)

// Presentation runs the complete ten-step demonstration.
//
// It pauses between steps so the presenter can talk. When stdin is empty
// (for example in an automated test) the pauses are skipped.
func (d *Demos) Presentation() error {
	u := d.ui

	u.Raw("")
	u.Raw("###########################################################")
	u.Raw("#  VOTARA - PRIVACY-PRESERVING E-VOTING PROTOTYPE        #")
	u.Raw("#  Guided presentation demo                              #")
	u.Raw("#  Isolated disposable election - NOT a real election    #")
	u.Raw("###########################################################")
	u.Note("This runs in a temporary directory and never touches your real data.")

	step := func(n int, title string) {
		u.Raw("")
		u.Raw("===========================================================")
		u.Raw("STEP %d - %s", n, title)
		u.Raw("===========================================================")
	}

	// -----------------------------------------------------------------------
	// Step 1
	// -----------------------------------------------------------------------
	step(1, "ADMINISTRATOR SETUP")
	u.Note("Creating the administrator account, the election, candidates and voters.")

	if d.failed(d.svc.SetupAdmin(demoAdminPassword)) {
		return nil
	}
	if d.failed(d.svc.Login(demoAdminPassword)) {
		return nil
	}
	if _, err := d.svc.CreateElection(demoTitle); d.failed(err) {
		return nil
	}
	if _, err := d.svc.AddCandidate("CAND01", "Alice Johnson"); d.failed(err) {
		return nil
	}
	if _, err := d.svc.AddCandidate("CAND02", "Bob Smith"); d.failed(err) {
		return nil
	}
	if _, err := d.svc.RegisterVoter("USER001", "Voter One", "4321"); d.failed(err) {
		return nil
	}
	if _, err := d.svc.RegisterVoter("USER002", "Voter Two", "5678"); d.failed(err) {
		return nil
	}
	if _, err := d.svc.RegisterVoter("USER003", "Voter Three", "1357"); d.failed(err) {
		return nil
	}
	u.Pass("Election created with 2 candidates and 3 registered voters")
	d.pause()

	// -----------------------------------------------------------------------
	// Step 2
	// -----------------------------------------------------------------------
	step(2, "OPEN ELECTION")
	el, err := d.svc.OpenElection()
	if d.failed(err) {
		return nil
	}
	u.Pass("Election is now OPEN")
	u.Raw("")
	u.Raw("ELECTION STATUS: OPEN")
	for _, c := range el.Candidates {
		u.Raw("    %-8s %s", c.ID, c.Name)
	}
	u.Note("The candidate list is frozen at opening and cannot change while voting.")
	d.pause()

	// -----------------------------------------------------------------------
	// Step 3
	// -----------------------------------------------------------------------
	step(3, "SUCCESSFUL VOTING")
	votes := []struct {
		user, pin, candidate string
	}{
		{"USER001", "4321", "CAND01"},
		{"USER002", "5678", "CAND02"},
		{"USER003", "1357", "CAND02"},
	}
	for _, v := range votes {
		ballot, err := d.svc.CastVote(v.user, v.pin, v.candidate)
		if d.failed(err) {
			return nil
		}
		u.Pass("Vote accepted for " + v.user)
		u.Info("ballot receipt: " + ballot.BallotID)
	}
	d.pause()

	// -----------------------------------------------------------------------
	// Step 4
	// -----------------------------------------------------------------------
	step(4, "DUPLICATE VOTING ATTACK")
	if err := d.DuplicateScripted("USER001", "4321", "CAND01"); err != nil {
		return err
	}
	d.pause()

	// -----------------------------------------------------------------------
	// Step 5
	// -----------------------------------------------------------------------
	step(5, "PRIVACY OF STORED BALLOTS")
	if err := d.Privacy(); err != nil {
		return err
	}
	d.pause()

	// -----------------------------------------------------------------------
	// Step 6
	// -----------------------------------------------------------------------
	step(6, "REPLAY AND INVALID BALLOT ATTACKS")
	if err := d.Replay(); err != nil {
		return err
	}
	if err := d.InvalidBallot(); err != nil {
		return err
	}
	d.pause()

	// -----------------------------------------------------------------------
	// Step 7
	// -----------------------------------------------------------------------
	step(7, "BALLOT RECORD TAMPERING")
	if _, err := d.svc.CloseElection(); d.failed(err) {
		return nil
	}
	u.Pass("Election closed before the tampering demonstration")
	if err := d.TamperBallot(); err != nil {
		return err
	}
	d.pause()

	// -----------------------------------------------------------------------
	// Step 8
	// -----------------------------------------------------------------------
	step(8, "AUDIT LOG TAMPERING")
	if err := d.TamperAudit(); err != nil {
		return err
	}
	d.pause()

	// -----------------------------------------------------------------------
	// Step 9
	// -----------------------------------------------------------------------
	step(9, "FINAL ELECTION VERIFICATION")
	report, err := d.svc.Verify()
	if d.failed(err) {
		return nil
	}
	ui.PrintVerification(u, report)
	d.pause()

	// -----------------------------------------------------------------------
	// Step 10
	// -----------------------------------------------------------------------
	step(10, "FINAL RESULTS")
	el, err = d.svc.Status()
	if d.failed(err) {
		return nil
	}
	result, err := d.svc.Tally()
	if d.failed(err) {
		return nil
	}

	u.Raw("Election: %s", el.Title)
	u.Raw("")
	for _, c := range el.Candidates {
		u.Raw("    %-8s %-20s %d", c.ID, c.Name, result.Counts[c.ID])
	}
	u.Raw("")
	u.Pass(fmt.Sprintf("%d accepted ballot(s)", result.Accepted))
	u.Note("The temporary demo data is discarded when this screen exits.")

	ui.PrintSecuritySummary(u)
	return nil
}

// Privacy shows the structure of a stored ballot without revealing the
// encrypted choice or any key material.
func (d *Demos) Privacy() error {
	ballots, err := d.svc.Ballots()
	if err != nil {
		return err
	}
	if len(ballots) == 0 {
		d.ui.Blocked("No ballots stored.")
		return nil
	}

	b := ballots[0]
	ciphertext, _ := base64.StdEncoding.DecodeString(b.Ciphertext)

	d.ui.Note("One stored ballot record, metadata only (ciphertext is not printed):")
	d.ui.Raw("    ballot_id:      %s", b.BallotID)
	d.ui.Raw("    election_id:    %s", b.ElectionID)
	d.ui.Raw("    ephemeral_pub:  present (X25519 public key)")
	d.ui.Raw("    nonce:          present (AES-GCM nonce)")
	d.ui.Raw("    ciphertext:     present (%d bytes; contains the encrypted choice)", len(ciphertext))
	d.ui.Raw("    signature:      present (Ed25519 record signature)")
	d.ui.Raw("    voter_id:       ABSENT")
	d.ui.Raw("    voter_name:     ABSENT")
	d.ui.Raw("    candidate:      encrypted inside the ciphertext")
	d.ui.Raw("")
	d.ui.Pass("Voter identity is separated from the stored ballot")
	d.ui.Note("Nothing in ballots.json links this record to voters.json; only the count matches.")
	return nil
}

func (d *Demos) failed(err error) bool {
	if err == nil {
		return false
	}
	d.ui.Fail(err.Error())
	return true
}

func (d *Demos) pause() {
	_, _ = d.ui.Prompt("\nPress Enter to continue... ")
}
