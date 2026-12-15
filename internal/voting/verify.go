package voting

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"strings"

	"votara/internal/model"
	"votara/internal/store"
)

// ballotInspection is the result of checking one stored record. It is
// computed once and reused by several verification sections.
type ballotInspection struct {
	ballot      model.Ballot
	signatureOK bool
	decryptOK   bool
	inner       ballotPlaintext
}

// Verify runs the full election verification and returns a structured report.
//
// It is read-only with respect to election data; the only writes are the
// VERIFICATION_STARTED / VERIFICATION_COMPLETED audit events. It never
// aborts at the first failure: every section is evaluated so the operator
// sees the whole picture.
func (s *Service) Verify() (model.VerificationReport, error) {
	_ = s.audit(EventVerificationStarted, "system", "election verification started")

	report := model.VerificationReport{}
	add := func(name string, ok bool, detail string) {
		report.Checks = append(report.Checks, model.CheckResult{Name: name, OK: ok, Detail: detail})
	}

	el, elErr := s.loadElection()
	if elErr != nil {
		add("Election state", false, elErr.Error())
		for _, name := range []string{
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
		} {
			add(name, false, "not evaluated: election unavailable")
		}
		report.Passed = false
		_ = s.audit(EventVerificationCompleted, "system", "election verification FAILED")
		return report, nil
	}
	report.ElectionID = el.ID

	// A. Election state ------------------------------------------------------
	if el.Status == model.StatusClosed {
		add("Election state", true, "election is CLOSED")
	} else {
		add("Election state", false,
			"election must be CLOSED before verification, current status is "+el.Status)
	}

	// B. Candidate integrity -------------------------------------------------
	candSnapOK, candSnapDetail := s.checkCandidateSnapshot(el)
	add("Candidate integrity", candSnapOK, candSnapDetail)

	keys, keysErr := s.loadKeys()
	ballots, ballotsErr := s.loadBallots()
	voters, votersErr := s.loadVoters()

	// C-F. Per-ballot checks ------------------------------------------------
	var inspections []ballotInspection
	sigOK, sigDetail := false, "not evaluated"
	encOK, encDetail := false, "not evaluated"
	bindOK, bindDetail := false, "not evaluated"
	candOK, candDetail := false, "not evaluated"
	replayOK, replayDetail := false, "not evaluated"

	switch {
	case keysErr != nil:
		msg := "election keys unavailable: " + keysErr.Error()
		sigDetail, encDetail, bindDetail, candDetail, replayDetail = msg, msg, msg, msg, msg
	case ballotsErr != nil:
		msg := "ballot store unavailable: " + ballotsErr.Error()
		sigDetail, encDetail, bindDetail, candDetail, replayDetail = msg, msg, msg, msg, msg
	default:
		inspections = s.inspectBallots(keys, ballots.Ballots)
		sigOK, sigDetail = summarizeSignatures(inspections)
		encOK, encDetail = summarizeDecryption(inspections)
		bindOK, bindDetail = checkElectionBinding(el, ballots.Ballots)
		candOK, candDetail = checkCandidateValidity(el, inspections)
		replayOK, replayDetail = checkReplayProtection(ballots.Ballots)
		if !sigOK {
			_ = s.audit(EventBallotIntegrityFailed, "system", sigDetail)
		}
	}
	add("Ballot signatures", sigOK, sigDetail)
	add("Ballot encryption/authentication", encOK, encDetail)
	add("Replay protection", replayOK, replayDetail)
	add("Election binding", bindOK, bindDetail)
	add("Candidate validity", candOK, candDetail)

	// G. One-vote rule -------------------------------------------------------
	ballotCount := 0
	if ballotsErr == nil {
		ballotCount = len(ballots.Ballots)
	}
	if votersErr != nil {
		add("One-vote rule", false, "voter store unavailable: "+votersErr.Error())
	} else {
		ok, detail := checkOneVote(voters, ballotCount)
		add("One-vote rule", ok, detail)
	}

	// H. Privacy structure ---------------------------------------------------
	if votersErr != nil {
		add("Privacy structure", false, "voter store unavailable: "+votersErr.Error())
	} else {
		ok, detail := s.checkPrivacy(el, voters)
		add("Privacy structure", ok, detail)
	}

	// I. Audit chain ---------------------------------------------------------
	auditLog, auditErr := s.loadAudit()
	if auditErr != nil {
		add("Audit chain", false, "audit log unreadable: "+auditErr.Error())
	} else {
		ok, detail := checkAuditChain(auditLog)
		add("Audit chain", ok, detail)
	}

	// J. Tally consistency ---------------------------------------------------
	tallyOK, tallyDetail := s.checkTallyConsistency(el)
	add("Tally consistency", tallyOK, tallyDetail)

	// K. Overall -------------------------------------------------------------
	report.Passed = true
	for _, c := range report.Checks {
		if !c.OK {
			report.Passed = false
			break
		}
	}

	status := "PASSED"
	if !report.Passed {
		status = "FAILED"
	}
	_ = s.audit(EventVerificationCompleted, "system", "election verification "+status)

	return report, nil
}

// ---------------------------------------------------------------------------
// Check helpers
// ---------------------------------------------------------------------------

func (s *Service) inspectBallots(keys *model.ElectionKeys, ballots []model.Ballot) []ballotInspection {
	out := make([]ballotInspection, len(ballots))
	for i, b := range ballots {
		out[i].ballot = b
		out[i].signatureOK = s.verifyBallotSignature(keys, b) == nil
		if inner, err := s.openBallot(keys, b); err == nil {
			out[i].decryptOK = true
			out[i].inner = inner
		}
	}
	return out
}

func summarizeSignatures(in []ballotInspection) (bool, string) {
	failed := 0
	for _, x := range in {
		if !x.signatureOK {
			failed++
		}
	}
	if failed > 0 {
		return false, fmt.Sprintf("%d of %d ballot(s) failed Ed25519 signature verification", failed, len(in))
	}
	return true, fmt.Sprintf("%d ballot signature(s) verified", len(in))
}

func summarizeDecryption(in []ballotInspection) (bool, string) {
	failed := 0
	for _, x := range in {
		if !x.decryptOK {
			failed++
		}
	}
	if failed > 0 {
		return false, fmt.Sprintf("%d of %d ballot(s) failed AES-GCM authentication/decryption", failed, len(in))
	}
	return true, fmt.Sprintf("%d ballot(s) decrypted and authenticated", len(in))
}

func checkElectionBinding(el *model.Election, ballots []model.Ballot) (bool, string) {
	for _, b := range ballots {
		if b.ElectionID != el.ID {
			return false, fmt.Sprintf("ballot %s is bound to election %q, not %q", b.BallotID, b.ElectionID, el.ID)
		}
	}
	return true, fmt.Sprintf("all ballots bound to election %s", el.ID)
}

func checkCandidateValidity(el *model.Election, in []ballotInspection) (bool, string) {
	failed := 0
	for _, x := range in {
		if !x.decryptOK {
			continue // already reported by the encryption check
		}
		if _, ok := findCandidate(el.Candidates, x.inner.CandidateID); !ok {
			failed++
		}
	}
	if failed > 0 {
		return false, fmt.Sprintf("%d ballot(s) reference a candidate outside the frozen snapshot", failed)
	}
	return true, "every decrypted ballot references a frozen candidate"
}

func checkReplayProtection(ballots []model.Ballot) (bool, string) {
	seen := make(map[string]bool, len(ballots))
	for _, b := range ballots {
		if seen[b.BallotID] {
			return false, "duplicate ballot ID " + b.BallotID
		}
		seen[b.BallotID] = true
	}
	return true, fmt.Sprintf("%d unique ballot ID(s)", len(ballots))
}

func checkOneVote(voters *model.VoterList, ballotCount int) (bool, string) {
	seen := make(map[string]bool, len(voters.Voters))
	voted := 0
	for _, v := range voters.Voters {
		if seen[v.UserID] {
			return false, "duplicate voter record detected"
		}
		seen[v.UserID] = true
		if v.HasVoted {
			voted++
		}
	}
	if voted != ballotCount {
		return false, fmt.Sprintf("%d voter(s) marked as voted but %d ballot(s) stored", voted, ballotCount)
	}
	return true, fmt.Sprintf("%d voted voter(s) match %d stored ballot(s)", voted, ballotCount)
}

func (s *Service) checkCandidateSnapshot(el *model.Election) (bool, string) {
	if len(el.Candidates) == 0 {
		return false, "candidate snapshot is empty"
	}

	registry, err := s.loadCandidates()
	if err != nil {
		return false, err.Error()
	}

	seen := make(map[string]bool, len(el.Candidates))
	for _, c := range el.Candidates {
		if !idPattern.MatchString(c.ID) {
			return false, "invalid candidate ID " + c.ID
		}
		if seen[c.ID] {
			return false, "duplicate candidate ID " + c.ID
		}
		seen[c.ID] = true

		reg, ok := findCandidate(registry.Candidates, c.ID)
		if !ok || reg.Name != c.Name {
			return false, "candidate snapshot differs from the registry for " + c.ID
		}
	}
	return true, fmt.Sprintf("%d candidate(s) verified against the registry", len(el.Candidates))
}

// checkPrivacy enforces the two structural privacy promises:
//
//   - a ballot record has exactly the expected fields (no voter_id,
//     candidate_id or other plaintext leak), and its deterministic metadata
//     contains no voter ID/name or candidate ID/name;
//   - no audit event with a voter as actor mentions a candidate.
//
// The ciphertext, nonce, ephemeral key and signature are base64-encoded
// random bytes. Substring matching inside them would produce false positives
// (a three-letter candidate name can appear by chance), so they are checked
// by decryption and length instead.
func (s *Service) checkPrivacy(el *model.Election, voters *model.VoterList) (bool, string) {
	raw, err := s.st.ReadFile(fileBallots)
	if err != nil && !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, store.ErrNotFound) {
		return false, "ballot store unreadable"
	}

	var doc struct {
		Ballots []map[string]json.RawMessage `json:"ballots"`
	}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &doc); err != nil {
			return false, "ballot store is not valid JSON: " + err.Error()
		}
	}

	allowed := map[string]bool{
		"ballot_id":     true,
		"election_id":   true,
		"ephemeral_pub": true,
		"nonce":         true,
		"ciphertext":    true,
		"cast_at":       true,
		"signature":     true,
	}

	for i, record := range doc.Ballots {
		for key := range record {
			if !allowed[key] {
				return false, fmt.Sprintf("ballot %d contains unexpected field %q", i+1, key)
			}
		}

		for _, key := range []string{"ballot_id", "election_id", "cast_at"} {
			value := string(record[key])
			for _, v := range voters.Voters {
				if strings.Contains(value, v.UserID) {
					return false, "ballot metadata contains a voter identity"
				}
				if v.Name != "" && strings.Contains(value, v.Name) {
					return false, "ballot metadata contains a voter name"
				}
			}
			for _, c := range el.Candidates {
				if strings.Contains(value, c.ID) {
					return false, "ballot metadata contains a plaintext candidate ID"
				}
				if c.Name != "" && strings.Contains(value, c.Name) {
					return false, "ballot metadata contains a plaintext candidate name"
				}
			}
		}
	}

	auditLog, err := s.loadAudit()
	if err != nil {
		return false, "audit log unreadable: " + err.Error()
	}

	voterIDs := make(map[string]bool, len(voters.Voters))
	for _, v := range voters.Voters {
		voterIDs[v.UserID] = true
	}

	for _, ev := range auditLog.Events {
		if !voterIDs[ev.Actor] {
			continue
		}
		for _, c := range el.Candidates {
			if strings.Contains(ev.Details, c.ID) ||
				(c.Name != "" && strings.Contains(strings.ToLower(ev.Details), strings.ToLower(c.Name))) {
				return false, fmt.Sprintf("audit event %d links a voter to a candidate", ev.Seq)
			}
		}
	}

	return true, "ballot records hold no voter identity or plaintext candidate; audit holds no voter-to-candidate link"
}

func (s *Service) checkTallyConsistency(el *model.Election) (bool, string) {
	result, err := s.Tally()
	if err != nil {
		return false, err.Error()
	}

	sum := 0
	for _, c := range el.Candidates {
		n, ok := result.Counts[c.ID]
		if !ok {
			return false, "candidate " + c.ID + " is missing from the tally"
		}
		sum += n
	}

	if sum != result.Accepted {
		return false, fmt.Sprintf("sum of candidate counts (%d) != accepted ballots (%d)", sum, result.Accepted)
	}

	ballots, err := s.loadBallots()
	if err != nil {
		return false, err.Error()
	}
	if result.Accepted+result.Invalid != len(ballots.Ballots) {
		return false, fmt.Sprintf("accepted (%d) + invalid (%d) != stored ballots (%d)",
			result.Accepted, result.Invalid, len(ballots.Ballots))
	}

	return true, fmt.Sprintf("%d accepted ballot(s) counted across %d candidate(s)", result.Accepted, len(el.Candidates))
}
