package web

import (
	"bytes"
	"net/http"
	"strings"

	"votara/internal/demo"
	"votara/internal/ui"
)

// demoActions maps URL path segments to presentation titles. The actual work
// is done by the existing demo package: the web UI only captures its terminal
// output and displays it, so CLI and browser show the same attacks.
var demoActions = map[string]string{
	"duplicate":     "Duplicate voting attack",
	"replay":        "Replay attack",
	"invalid":       "Forged ballot",
	"tamper-ballot": "Ballot tampering",
	"tamper-audit":  "Audit tampering",
	"verify":        "Full election verification",
}

func (s *Server) demoPageData(r *http.Request) pageData {
	d := s.baseData(r)
	d.Title = "Security demos"
	d.Nav = "admin"

	el, err := s.svc.Status()
	if err != nil {
		return d
	}
	d.Election = el
	if candidates, cerr := s.svc.Candidates(); cerr == nil {
		d.Candidates = candidates
	}
	return d
}

func (s *Server) handleDemoPage(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.render(w, "demos", s.demoPageData(r))
}

// handleDemo runs one scripted demonstration. The demo package restores any
// file it tampers with; the server mutex spans the whole run so no other
// request can observe the temporarily modified state.
func (s *Server) handleDemo(w http.ResponseWriter, r *http.Request) {
	action := r.PathValue("demo")
	title, ok := demoActions[action]
	if !ok {
		s.renderError(w, r, http.StatusNotFound, "Unknown demonstration.")
		return
	}

	userID := r.PostFormValue("user_id")
	pin := r.PostFormValue("pin")
	candidate := r.PostFormValue("candidate")
	if action == "duplicate" && (userID == "" || pin == "" || candidate == "") {
		s.redirectFlash(w, r, "/admin/demos",
			"The duplicate-voting demo needs a voter ID, PIN and candidate.", flashError)
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	var buf bytes.Buffer
	u := ui.New(strings.NewReader(""), &buf)
	demos := demo.New(s.svc, u)

	var err error
	switch action {
	case "duplicate":
		err = demos.DuplicateScripted(userID, pin, candidate)
	case "replay":
		err = demos.Replay()
	case "invalid":
		err = demos.InvalidBallot()
	case "tamper-ballot":
		err = demos.TamperBallot()
	case "tamper-audit":
		err = demos.TamperAudit()
	case "verify":
		err = demos.Verify()
	}
	if err != nil {
		buf.WriteString("\n[demo error] " + err.Error() + "\n")
	}

	d := s.demoPageData(r)
	d.Demo = title
	d.Output = buf.String()
	s.render(w, "demos", d)
}
