package web

import (
	"errors"
	"log"
	"net/http"
	"strings"

	"votara/internal/model"
	"votara/internal/voting"
)

// handleStatus renders the public election status page.
func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()

	d := s.baseData(r)
	d.Title = "Status"
	d.Nav = "status"

	el, err := s.svc.Status()
	switch {
	case errors.Is(err, voting.ErrNoElection):
		// No election yet; the template shows the empty state.
	case err != nil:
		log.Printf("web: status: %v", err)
		s.renderError(w, r, http.StatusInternalServerError, "Could not read the election.")
		return
	default:
		d.Election = el

		candidates, cerr := s.svc.Candidates()
		if cerr != nil {
			log.Printf("web: status candidates: %v", cerr)
			s.renderError(w, r, http.StatusInternalServerError, "Could not read the candidate list.")
			return
		}
		d.Candidates = candidates

		voters, ballots, cerr := s.svc.Counts()
		if cerr != nil {
			log.Printf("web: status counts: %v", cerr)
			s.renderError(w, r, http.StatusInternalServerError, "Could not read the participation counts.")
			return
		}
		d.Counts = &counts{Voters: voters, Ballots: ballots}
	}

	s.render(w, "status", d)
}

// votePageData loads the election and candidate list for the voting page. It
// returns no error when no election exists; the template handles that state.
func (s *Server) votePageData(r *http.Request) (pageData, error) {
	d := s.baseData(r)
	d.Title = "Vote"
	d.Nav = "vote"

	el, err := s.svc.Status()
	if errors.Is(err, voting.ErrNoElection) {
		return d, nil
	}
	if err != nil {
		return d, err
	}

	d.Election = el
	if el.Status == model.StatusOpen {
		candidates, cerr := s.svc.Candidates()
		if cerr != nil {
			return d, cerr
		}
		d.Candidates = candidates
	} else {
		d.Notice = "Voting is not available: the election is " + el.Status + "."
	}
	return d, nil
}

func (s *Server) handleVoteForm(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()

	d, err := s.votePageData(r)
	if err != nil {
		log.Printf("web: vote form: %v", err)
		s.renderError(w, r, http.StatusInternalServerError, "Could not prepare the voting page.")
		return
	}
	s.render(w, "vote", d)
}

// handleCastVote runs the same service flow as CLI option [7]: eligibility,
// PIN, duplicate check, candidate validation, encryption, signing and storage.
// The voter's PIN is never logged or stored.
func (s *Server) handleCastVote(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()

	ballot, err := s.svc.CastVote(
		r.PostFormValue("user_id"),
		r.PostFormValue("pin"),
		r.PostFormValue("candidate"),
	)
	if err != nil {
		d, derr := s.votePageData(r)
		if derr != nil {
			log.Printf("web: vote page after error: %v", derr)
			s.renderError(w, r, http.StatusInternalServerError, "Could not prepare the voting page.")
			return
		}
		d.Error = displayMessage(err)
		d.ErrorKind = flashKindFor(err)
		d.ErrorField = errorFieldFor(err)
		s.renderStatus(w, http.StatusBadRequest, "vote", d)
		return
	}

	s.redirectFlash(w, r, "/",
		"Vote accepted. Ballot receipt: "+ballot.BallotID+
			"\nThe stored ballot contains no voter ID and no plaintext candidate.",
		flashPass)
}

func (s *Server) handleResults(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()

	d := s.baseData(r)
	d.Title = "Results"
	d.Nav = "results"

	el, err := s.svc.Status()
	switch {
	case errors.Is(err, voting.ErrNoElection):
		d.Notice = "No election has been created yet."
		s.render(w, "results", d)
		return
	case err != nil:
		log.Printf("web: results status: %v", err)
		s.renderError(w, r, http.StatusInternalServerError, "Could not read the election.")
		return
	}
	d.Election = el

	if el.Status != model.StatusClosed {
		d.Notice = "Results are available after the election is closed. Current status: " + el.Status + "."
		s.render(w, "results", d)
		return
	}

	candidates, cerr := s.svc.Candidates()
	if cerr != nil {
		log.Printf("web: results candidates: %v", cerr)
		s.renderError(w, r, http.StatusInternalServerError, "Could not read the candidate list.")
		return
	}
	result, cerr := s.svc.Tally()
	if cerr != nil {
		log.Printf("web: tally: %v", cerr)
		s.renderError(w, r, http.StatusInternalServerError, "Could not tally the ballots.")
		return
	}

	d.Candidates = candidates
	d.Tally = &result

	// Build presentation rows from aggregate counts only. BarMax is the
	// largest count, so the longest bar always fills the available width.
	d.BarMax = 1
	d.Results = make([]resultRow, 0, len(candidates))
	for _, c := range candidates {
		votes := result.Counts[c.ID]
		d.Results = append(d.Results, resultRow{ID: c.ID, Name: c.Name, Votes: votes})
		if votes > d.BarMax {
			d.BarMax = votes
		}
	}

	// Surface the most recent verification outcome, but only if it happened
	// after this election closed. This is read-only: it never runs Verify and
	// therefore never writes to the audit log from a GET request.
	if events, aerr := s.svc.AuditEvents(); aerr == nil {
		for i := len(events) - 1; i >= 0; i-- {
			ev := events[i]
			if ev.Type != voting.EventVerificationCompleted {
				continue
			}
			if el.ClosedAt != nil && ev.Time.Before(*el.ClosedAt) {
				break
			}
			switch {
			case strings.Contains(ev.Details, "PASSED"):
				d.VerificationStatus = "PASSED"
			case strings.Contains(ev.Details, "FAILED"):
				d.VerificationStatus = "FAILED"
			}
			break
		}
	}

	s.render(w, "results", d)
}

// handleVerify runs the complete 11-section verification. It is a POST because
// Verify appends audit events; a GET would let prefetchers mutate the log.
func (s *Server) handleVerify(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()

	report, err := s.svc.Verify()
	if err != nil {
		log.Printf("web: verify: %v", err)
		s.renderError(w, r, http.StatusInternalServerError, "Verification could not be completed.")
		return
	}

	d := s.baseData(r)
	d.Title = "Verification"
	d.Report = &report
	s.render(w, "verify", d)
}
