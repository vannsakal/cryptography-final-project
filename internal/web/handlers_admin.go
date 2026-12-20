package web

import (
	"errors"
	"log"
	"net/http"

	"votara/internal/voting"
)

// ---------------------------------------------------------------------------
// Login and session
// ---------------------------------------------------------------------------

// loginPageData collects the shared login/setup page values.
func (s *Server) loginPageData(r *http.Request, configured bool) pageData {
	d := s.baseData(r)
	d.Title = "Admin"
	d.Nav = "admin"
	d.Configured = configured
	return d
}

func (s *Server) handleLoginForm(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.sessions.isAdmin(sessionFrom(r)) {
		http.Redirect(w, r, "/admin", http.StatusSeeOther)
		return
	}

	configured, err := s.svc.AdminConfigured()
	if err != nil {
		log.Printf("web: admin state: %v", err)
		s.renderError(w, r, http.StatusInternalServerError, "Could not read the administrator state.")
		return
	}

	s.render(w, "login", s.loginPageData(r, configured))
}

// handleLogin performs first-run setup (when no admin exists) or normal login.
// Failures render the form in place so the offending field can be highlighted;
// there is no redirect for validation or credential errors.
//
// The service keeps one process-global loggedIn flag; web authorization is
// enforced by the session cookie instead (see requireAdmin).
func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()

	configured, err := s.svc.AdminConfigured()
	if err != nil {
		s.mu.Unlock()
		log.Printf("web: admin state: %v", err)
		s.renderError(w, r, http.StatusInternalServerError, "Could not read the administrator state.")
		return
	}

	password := r.PostFormValue("password")
	if !configured {
		if password != r.PostFormValue("confirm") {
			s.mu.Unlock()
			d := s.loginPageData(r, false)
			d.Error = "Passwords do not match."
			d.ErrorKind = flashError
			d.ErrorField = "confirm"
			s.renderStatus(w, http.StatusBadRequest, "login", d)
			return
		}
		if err := s.svc.SetupAdmin(password); err != nil {
			s.mu.Unlock()
			d := s.loginPageData(r, false)
			d.Error = displayMessage(err)
			d.ErrorKind = flashError
			d.ErrorField = "password"
			s.renderStatus(w, http.StatusBadRequest, "login", d)
			return
		}
		configured = true
	}

	if err := s.svc.Login(password); err != nil {
		s.mu.Unlock()
		d := s.loginPageData(r, configured)
		d.Error = displayMessage(err)
		d.ErrorKind = flashError
		d.ErrorField = errorFieldFor(err)
		s.renderStatus(w, http.StatusUnauthorized, "login", d)
		return
	}
	s.mu.Unlock()

	fresh, err := s.sessions.rotate(w, sessionFrom(r), true)
	if err != nil {
		// Do not leave the process-global admin flag enabled if the session
		// could not be rotated.
		s.mu.Lock()
		s.svc.Logout()
		s.mu.Unlock()
		log.Printf("web: rotate session: %v", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	s.sessions.setFlash(fresh, "Administrator authenticated.", flashPass)
	http.Redirect(w, r, "/admin", http.StatusSeeOther)
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	// Clear the service-level admin flag as well. Web authorization is based
	// on the session cookie, but leaving the process-global flag set after a
	// logout would be inconsistent and weakens the second line of defence.
	s.mu.Lock()
	s.svc.Logout()
	s.mu.Unlock()

	fresh, err := s.sessions.rotate(w, sessionFrom(r), false)
	if err != nil {
		log.Printf("web: rotate session: %v", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	s.sessions.setFlash(fresh, "Logged out.", flashInfo)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// ---------------------------------------------------------------------------
// Dashboard
// ---------------------------------------------------------------------------

func (s *Server) dashboardData(r *http.Request) (pageData, error) {
	d := s.baseData(r)
	d.Title = "Admin"
	d.Nav = "admin"

	el, err := s.svc.Status()
	if errors.Is(err, voting.ErrNoElection) {
		return d, nil
	}
	if err != nil {
		return d, err
	}
	d.Election = el

	candidates, err := s.svc.Candidates()
	if err != nil {
		return d, err
	}
	d.Candidates = candidates

	voters, ballots, err := s.svc.Counts()
	if err != nil {
		return d, err
	}
	d.Counts = &counts{Voters: voters, Ballots: ballots}
	return d, nil
}

func (s *Server) handleDashboard(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()

	d, err := s.dashboardData(r)
	if err != nil {
		log.Printf("web: dashboard: %v", err)
		s.renderError(w, r, http.StatusInternalServerError, "Could not load the dashboard.")
		return
	}
	s.render(w, "dashboard", d)
}

// ---------------------------------------------------------------------------
// Election administration
// ---------------------------------------------------------------------------

func (s *Server) handleCreateElection(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()

	el, err := s.svc.CreateElection(r.PostFormValue("title"))
	if err != nil {
		s.redirectFlash(w, r, "/admin", displayMessage(err), flashKindFor(err))
		return
	}
	s.redirectFlash(w, r, "/admin",
		"Election "+el.ID+" created. Add candidates, then open it.", flashPass)
}

func (s *Server) handleAddCandidate(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()

	c, err := s.svc.AddCandidate(r.PostFormValue("id"), r.PostFormValue("name"))
	if err != nil {
		s.redirectFlash(w, r, "/admin", displayMessage(err), flashKindFor(err))
		return
	}
	s.redirectFlash(w, r, "/admin", "Candidate "+c.ID+" ("+c.Name+") added.", flashPass)
}

func (s *Server) handleRegisterVoter(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()

	v, err := s.svc.RegisterVoter(r.PostFormValue("id"), r.PostFormValue("name"), r.PostFormValue("pin"))
	if err != nil {
		s.redirectFlash(w, r, "/admin", displayMessage(err), flashKindFor(err))
		return
	}
	s.redirectFlash(w, r, "/admin", "Voter "+v.UserID+" ("+v.Name+") registered; status NOT VOTED.", flashPass)
}

func (s *Server) handleOpen(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, err := s.svc.OpenElection(); err != nil {
		s.redirectFlash(w, r, "/admin", displayMessage(err), flashKindFor(err))
		return
	}
	s.redirectFlash(w, r, "/admin",
		"Election opened. The candidate list is now frozen.", flashPass)
}

func (s *Server) handleClose(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, err := s.svc.CloseElection(); err != nil {
		s.redirectFlash(w, r, "/admin", displayMessage(err), flashKindFor(err))
		return
	}
	s.redirectFlash(w, r, "/admin",
		"Election closed. No further votes will be accepted.", flashPass)
}

// ---------------------------------------------------------------------------
// Read-only admin pages
// ---------------------------------------------------------------------------

func (s *Server) handleVoters(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()

	d := s.baseData(r)
	d.Title = "Voters"
	d.Nav = "admin"

	voters, err := s.svc.ListVoters()
	if err != nil {
		log.Printf("web: voters: %v", err)
		s.renderError(w, r, http.StatusInternalServerError, "Could not read the voter registry.")
		return
	}
	d.Voters = voters
	s.render(w, "voters", d)
}

func (s *Server) handleAudit(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()

	d := s.baseData(r)
	d.Title = "Audit log"
	d.Nav = "admin"

	events, err := s.svc.AuditEvents()
	if err != nil {
		log.Printf("web: audit: %v", err)
		s.renderError(w, r, http.StatusInternalServerError, "Could not read the audit log.")
		return
	}
	d.Events = events
	s.render(w, "audit", d)
}
