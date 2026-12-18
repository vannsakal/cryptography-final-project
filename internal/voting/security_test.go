package voting

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"votara/internal/model"
)

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

func readAuditFile(t *testing.T, dir string) model.AuditLog {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, "audit.json"))
	if err != nil {
		t.Fatalf("read audit.json: %v", err)
	}
	var log model.AuditLog
	if err := json.Unmarshal(raw, &log); err != nil {
		t.Fatalf("parse audit.json: %v", err)
	}
	return log
}

func writeAuditFile(t *testing.T, dir string, log model.AuditLog) {
	t.Helper()
	raw, err := json.MarshalIndent(log, "", "  ")
	if err != nil {
		t.Fatalf("marshal audit: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "audit.json"), append(raw, '\n'), 0o600); err != nil {
		t.Fatalf("write audit.json: %v", err)
	}
}

func castAndGetBallot(t *testing.T, svc *Service) (model.Ballot, *model.ElectionKeys) {
	t.Helper()
	b, err := svc.CastVote("USER001", testPIN, "CAND01")
	if err != nil {
		t.Fatalf("CastVote: %v", err)
	}
	keys, err := svc.loadKeys()
	if err != nil {
		t.Fatalf("loadKeys: %v", err)
	}
	return *b, keys
}

func checkByName(t *testing.T, report model.VerificationReport, name string) model.CheckResult {
	t.Helper()
	for _, c := range report.Checks {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("verification report has no check named %q", name)
	return model.CheckResult{}
}

// ---------------------------------------------------------------------------
// Ed25519 record integrity
// ---------------------------------------------------------------------------

func TestBallotSignatureVerifies(t *testing.T) {
	svc, _ := openService(t)
	ballot, keys := castAndGetBallot(t, svc)

	if ballot.Signature == "" {
		t.Fatal("stored ballot has no signature")
	}
	if err := svc.verifyBallotSignature(keys, ballot); err != nil {
		t.Fatalf("valid ballot signature rejected: %v", err)
	}
}

func TestModifiedBallotFailsSignature(t *testing.T) {
	svc, _ := openService(t)
	ballot, keys := castAndGetBallot(t, svc)

	mutations := []struct {
		name   string
		mutate func(*model.Ballot)
	}{
		{"ballot_id", func(b *model.Ballot) { b.BallotID = strings.Repeat("0", 32) }},
		{"election_id", func(b *model.Ballot) { b.ElectionID = "ELEC-999" }},
		{"ephemeral_pub", func(b *model.Ballot) { b.EphemeralPub += "AA" }},
		{"nonce", func(b *model.Ballot) { b.Nonce += "AA" }},
		{"ciphertext", func(b *model.Ballot) { b.Ciphertext += "AA" }},
		{"cast_at", func(b *model.Ballot) { b.CastAt = b.CastAt.Add(time.Second) }},
		{"signature", func(b *model.Ballot) { b.Signature = strings.Repeat("A", 88) }},
	}

	for _, m := range mutations {
		t.Run(m.name, func(t *testing.T) {
			changed := ballot
			m.mutate(&changed)
			err := svc.verifyBallotSignature(keys, changed)
			if err == nil {
				t.Fatalf("signature verified after changing %s", m.name)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// Replay protection
// ---------------------------------------------------------------------------

func TestReplayOfStoredBallotIsRejected(t *testing.T) {
	svc, _ := openService(t)
	ballot, _ := castAndGetBallot(t, svc)

	err := svc.SubmitBallot(ballot)
	mustErr(t, err, ErrReplay)

	ballots, err := svc.Ballots()
	must(t, err)
	if len(ballots) != 1 {
		t.Fatalf("%d ballots stored after replay attempt, want 1", len(ballots))
	}

	log := readAuditFile(t, svc.DataDir())
	found := false
	for _, ev := range log.Events {
		if ev.Type == EventReplayBlocked {
			found = true
		}
	}
	if !found {
		t.Fatal("replay attempt was not recorded in the audit log")
	}
}

func TestForgedBallotIsRejected(t *testing.T) {
	svc, _ := openService(t)
	el, err := svc.Status()
	must(t, err)

	forged := model.Ballot{
		BallotID:     strings.Repeat("f", 32),
		ElectionID:   el.ID,
		EphemeralPub: base64.StdEncoding.EncodeToString(make([]byte, 32)),
		Nonce:        base64.StdEncoding.EncodeToString(make([]byte, 12)),
		Ciphertext:   base64.StdEncoding.EncodeToString(make([]byte, 32)),
		CastAt:       time.Now().UTC(),
		Signature:    base64.StdEncoding.EncodeToString(make([]byte, 64)),
	}

	mustErr(t, svc.SubmitBallot(forged), ErrBadSignature)

	ballots, err := svc.Ballots()
	must(t, err)
	if len(ballots) != 0 {
		t.Fatalf("%d ballots stored after forged submission, want 0", len(ballots))
	}
}

func TestDuplicateBallotIDInStoreIsDetected(t *testing.T) {
	svc, dir := openService(t)
	ballot, _ := castAndGetBallot(t, svc)

	// Append the identical record a second time, bypassing SubmitBallot, to
	// simulate a storage-level duplicate. Verification must notice.
	list := readBallotFile(t, dir)
	list.Ballots = append(list.Ballots, ballot)
	writeBallotFile(t, dir, list)

	ok, detail := checkReplayProtection(list.Ballots)
	if ok {
		t.Fatal("duplicate ballot ID was not detected")
	}
	if !strings.Contains(detail, "duplicate ballot ID") {
		t.Fatalf("unexpected detail: %s", detail)
	}
}

// ---------------------------------------------------------------------------
// Audit chain
// ---------------------------------------------------------------------------

func TestAuditChainValid(t *testing.T) {
	svc, _ := openService(t)
	_, _ = castAndGetBallot(t, svc)

	log, err := svc.loadAudit()
	must(t, err)
	if len(log.Events) == 0 {
		t.Fatal("audit log is empty")
	}
	ok, detail := checkAuditChain(log)
	if !ok {
		t.Fatalf("audit chain invalid: %s", detail)
	}
}

func TestModifiedAuditEventBreaksChain(t *testing.T) {
	svc, dir := openService(t)
	_, _ = castAndGetBallot(t, svc)

	log := readAuditFile(t, dir)
	log.Events[0].Details = "tampered details"
	writeAuditFile(t, dir, log)

	loaded, err := svc.loadAudit()
	must(t, err)
	ok, _ := checkAuditChain(loaded)
	if ok {
		t.Fatal("tampered audit event still passed chain validation")
	}
}

func TestRemovedAuditEventBreaksChain(t *testing.T) {
	svc, dir := openService(t)
	_, _ = castAndGetBallot(t, svc)

	log := readAuditFile(t, dir)
	if len(log.Events) < 2 {
		t.Skip("need at least two audit events")
	}
	log.Events = append(log.Events[:1], log.Events[2:]...)
	writeAuditFile(t, dir, log)

	loaded, err := svc.loadAudit()
	must(t, err)
	ok, _ := checkAuditChain(loaded)
	if ok {
		t.Fatal("audit chain passed after an event was removed")
	}
}

func TestAuditVoteEventsDoNotRevealChoice(t *testing.T) {
	svc, _ := openService(t)
	_, _ = castAndGetBallot(t, svc)

	log, err := svc.loadAudit()
	must(t, err)

	for _, ev := range log.Events {
		if ev.Actor != "USER001" {
			continue
		}
		if strings.Contains(ev.Details, "CAND01") || strings.Contains(ev.Details, "Alice") {
			t.Fatalf("audit event leaks a candidate choice: %+v", ev)
		}
	}
}

// ---------------------------------------------------------------------------
// Full verification
// ---------------------------------------------------------------------------

func TestVerificationPassesForValidElection(t *testing.T) {
	svc, _ := openService(t)
	_, err := svc.RegisterVoter("USER002", "Voter Two", testPIN)
	must(t, err)

	_, _ = castAndGetBallot(t, svc)
	_, err = svc.CastVote("USER002", testPIN, "CAND02")
	must(t, err)

	_, err = svc.CloseElection()
	must(t, err)

	report, err := svc.Verify()
	must(t, err)

	if len(report.Checks) != 11 {
		t.Fatalf("report has %d checks, want 11", len(report.Checks))
	}
	want := []string{
		"Election state",
		"Candidate integrity",
		"Ballot signatures",
		"Ballot encryption/authentication",
		"Replay protection",
		"Election binding",
		"Candidate validity",
		"One-vote rule",
		"Privacy structure",
		"Audit chain",
		"Tally consistency",
	}
	for i, name := range want {
		if report.Checks[i].Name != name {
			t.Fatalf("check %d is %q, want %q", i, report.Checks[i].Name, name)
		}
	}
	if !report.Passed {
		for _, c := range report.Checks {
			if !c.OK {
				t.Logf("FAILED: %s: %s", c.Name, c.Detail)
			}
		}
		t.Fatal("valid election failed verification")
	}
}

func TestVerificationFailsOnTamperedBallot(t *testing.T) {
	svc, dir := openService(t)
	_, _ = castAndGetBallot(t, svc)
	_, err := svc.CloseElection()
	must(t, err)

	list := readBallotFile(t, dir)
	raw, err := base64.StdEncoding.DecodeString(list.Ballots[0].Ciphertext)
	must(t, err)
	raw[len(raw)-1] ^= 0xff
	list.Ballots[0].Ciphertext = base64.StdEncoding.EncodeToString(raw)
	writeBallotFile(t, dir, list)

	report, err := svc.Verify()
	must(t, err)
	if report.Passed {
		t.Fatal("tampered ballot passed verification")
	}
	if checkByName(t, report, "Ballot signatures").OK {
		t.Fatal("ballot signature check passed on a tampered record")
	}
	if checkByName(t, report, "Ballot encryption/authentication").OK {
		t.Fatal("encryption check passed on a tampered ciphertext")
	}
}

func TestVerificationFailsOnTamperedAudit(t *testing.T) {
	svc, dir := openService(t)
	_, _ = castAndGetBallot(t, svc)
	_, err := svc.CloseElection()
	must(t, err)

	log := readAuditFile(t, dir)
	log.Events[0].Details = "tampered"
	writeAuditFile(t, dir, log)

	report, err := svc.Verify()
	must(t, err)
	if report.Passed {
		t.Fatal("tampered audit log passed verification")
	}
	if checkByName(t, report, "Audit chain").OK {
		t.Fatal("audit chain check passed after tampering")
	}
}

func TestVerificationFailsWhenBallotCountMismatchesVoters(t *testing.T) {
	svc, dir := openService(t)
	_, err := svc.RegisterVoter("USER002", "Voter Two", testPIN)
	must(t, err)
	_, _ = castAndGetBallot(t, svc)
	_, err = svc.CastVote("USER002", testPIN, "CAND02")
	must(t, err)
	_, err = svc.CloseElection()
	must(t, err)

	// Delete one ballot directly from the store: two voters are marked as
	// voted but only one ballot remains.
	list := readBallotFile(t, dir)
	list.Ballots = list.Ballots[:1]
	writeBallotFile(t, dir, list)

	report, err := svc.Verify()
	must(t, err)
	if report.Passed {
		t.Fatal("verification passed despite a voter/ballot count mismatch")
	}
	if checkByName(t, report, "One-vote rule").OK {
		t.Fatal("one-vote check passed despite the mismatch")
	}
}

func TestVerificationFailsWhenElectionOpen(t *testing.T) {
	svc, _ := openService(t)

	report, err := svc.Verify()
	must(t, err)
	if report.Passed {
		t.Fatal("verification passed while the election was still OPEN")
	}
	if checkByName(t, report, "Election state").OK {
		t.Fatal("election state check passed while OPEN")
	}
}

func TestVerificationDetectsVoterToCandidateLinkInAudit(t *testing.T) {
	svc, _ := openService(t)
	_, _ = castAndGetBallot(t, svc)
	_, err := svc.CloseElection()
	must(t, err)

	// Inject a deliberately bad audit event. The hash chain stays valid
	// because we append through the normal audit function.
	must(t, svc.audit(EventVoteCast, "USER001", "voted for Alice"))

	report, err := svc.Verify()
	must(t, err)
	if checkByName(t, report, "Privacy structure").OK {
		t.Fatal("privacy check missed a voter-to-candidate link in the audit log")
	}
	if !checkByName(t, report, "Audit chain").OK {
		t.Fatal("audit chain should still be valid: the injected event was hashed correctly")
	}
	if report.Passed {
		t.Fatal("verification passed despite a privacy violation")
	}
}

func TestVerificationFailsWhenSignatureRemoved(t *testing.T) {
	svc, dir := openService(t)
	_, _ = castAndGetBallot(t, svc)
	_, err := svc.CloseElection()
	must(t, err)

	list := readBallotFile(t, dir)
	list.Ballots[0].Signature = ""
	writeBallotFile(t, dir, list)

	report, err := svc.Verify()
	must(t, err)
	if checkByName(t, report, "Ballot signatures").OK {
		t.Fatal("signature check passed with an empty signature")
	}
}

func TestVerificationPassesWithNoBallots(t *testing.T) {
	svc, _ := openService(t)
	_, err := svc.CloseElection()
	must(t, err)

	report, err := svc.Verify()
	must(t, err)
	if !report.Passed {
		for _, c := range report.Checks {
			if !c.OK {
				t.Logf("FAILED: %s: %s", c.Name, c.Detail)
			}
		}
		t.Fatal("a closed election with no ballots did not verify")
	}
}
