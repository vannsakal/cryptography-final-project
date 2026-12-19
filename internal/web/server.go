// Package web serves VOTARA's browser interface.
//
// It is a thin presentation layer over voting.Service: election rules,
// cryptography and storage stay in the existing packages. The web layer adds
// HTTP sessions, CSRF protection, HTML rendering and one process-wide mutex,
// because voting.Service and store.Store are written for a single-threaded CLI
// and are not safe for concurrent requests.
package web

import (
	"context"
	"embed"
	"errors"
	"html/template"
	"io/fs"
	"log"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"votara/internal/model"
	"votara/internal/voting"
)

//go:embed templates/*.html static/*
var assets embed.FS

// Server is the web front end. One Server owns one voting.Service and one data
// directory, mirroring the CLI's single-instance model.
type Server struct {
	svc       *voting.Service
	templates *template.Template
	sessions  *sessionStore
	limiter   *rateLimiter

	// mu serializes every call into voting.Service. The service and its JSON
	// store have no internal locking, so two concurrent requests could
	// otherwise interleave a load-modify-save cycle. For example, two votes
	// from the same voter could both read has_voted=false.
	mu sync.Mutex
}

// New builds a Server. Templates and CSS are embedded at build time, so no
// files need to be present at runtime.
func New(svc *voting.Service) (*Server, error) {
	tpl, err := template.ParseFS(assets, "templates/*.html")
	if err != nil {
		return nil, err
	}
	return &Server{
		svc:       svc,
		templates: tpl,
		sessions:  newSessionStore(30 * time.Minute),
		limiter:   newRateLimiter(),
	}, nil
}

// Handler returns the HTTP handler with routes and middleware installed.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	staticFS, err := fs.Sub(assets, "static")
	if err != nil {
		// The embedded layout is fixed at compile time; this cannot fail.
		panic(err)
	}
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServerFS(staticFS)))

	// Public pages.
	mux.HandleFunc("GET /{$}", s.handleStatus)
	mux.HandleFunc("GET /vote", s.handleVoteForm)
	mux.HandleFunc("POST /vote", s.handleCastVote)
	mux.HandleFunc("GET /results", s.handleResults)
	mux.HandleFunc("POST /verify", s.handleVerify)

	// Administrator pages.
	mux.HandleFunc("GET /admin/login", s.handleLoginForm)
	mux.HandleFunc("POST /admin/login", s.handleLogin)
	mux.HandleFunc("POST /admin/logout", s.requireAdmin(s.handleLogout))

	mux.HandleFunc("GET /admin", s.requireAdmin(s.handleDashboard))
	mux.HandleFunc("POST /admin/election", s.requireAdmin(s.handleCreateElection))
	mux.HandleFunc("POST /admin/candidates", s.requireAdmin(s.handleAddCandidate))
	mux.HandleFunc("POST /admin/voters", s.requireAdmin(s.handleRegisterVoter))
	mux.HandleFunc("GET /admin/voters", s.requireAdmin(s.handleVoters))
	mux.HandleFunc("POST /admin/open", s.requireAdmin(s.handleOpen))
	mux.HandleFunc("POST /admin/close", s.requireAdmin(s.handleClose))
	mux.HandleFunc("GET /admin/audit", s.requireAdmin(s.handleAudit))

	// Security demonstrations.
	mux.HandleFunc("GET /admin/demos", s.requireAdmin(s.handleDemoPage))
	mux.HandleFunc("POST /admin/demos/{demo}", s.requireAdmin(s.handleDemo))

	return s.middleware(mux)
}

// requireAdmin gates a handler on the web session, not on
// voting.Service.LoggedIn. The service flag is process-global, so relying on
// it alone would let any visitor perform admin actions after one person logs
// in. The service's own requireAdmin check remains a second line of defense.
func (s *Server) requireAdmin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.sessions.isAdmin(sessionFrom(r)) {
			http.Redirect(w, r, "/admin/login", http.StatusSeeOther)
			return
		}
		next(w, r)
	}
}

type sessionKey struct{}

func sessionFrom(r *http.Request) *session {
	sess, ok := r.Context().Value(sessionKey{}).(*session)
	if !ok {
		// middleware always installs a session; reaching this is a programming
		// error, not a user error.
		panic("web: request has no session")
	}
	return sess
}

// middleware installs security headers, the session and CSRF validation.
func (s *Server) middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if v := recover(); v != nil {
				log.Printf("web: panic serving %s %s: %v", r.Method, r.URL.Path, v)
				http.Error(w, "internal server error", http.StatusInternalServerError)
			}
		}()

		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Security-Policy",
			"default-src 'self'; script-src 'none'; object-src 'none'; "+
				"base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Permissions-Policy",
			"camera=(), microphone=(), geolocation=(), payment=()")
		w.Header().Set("Cross-Origin-Opener-Policy", "same-origin")
		w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")

		// Static assets are public and session-free. Skipping session
		// creation here stops a stylesheet request from allocating a session.
		if strings.HasPrefix(r.URL.Path, "/static/") {
			next.ServeHTTP(w, r)
			return
		}

		sess, isNew, err := s.sessions.get(r)
		if err != nil {
			log.Printf("web: create session: %v", err)
			http.Error(w, "internal server error", http.StatusInternalServerError)
			return
		}
		if isNew {
			s.sessions.setCookie(w, sess)
		}
		r = r.WithContext(context.WithValue(r.Context(), sessionKey{}, sess))

		if r.Method == http.MethodPost {
			if !s.allowPost(r) {
				w.Header().Set("Retry-After", "60")
				s.renderError(w, r, http.StatusTooManyRequests,
					"Too many requests. Please wait a minute and try again.")
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
			if err := r.ParseForm(); err != nil {
				var tooLarge *http.MaxBytesError
				if errors.As(err, &tooLarge) {
					s.renderError(w, r, http.StatusRequestEntityTooLarge,
						"The submitted form is too large.")
					return
				}
				s.renderError(w, r, http.StatusBadRequest,
					"The submitted form could not be read.")
				return
			}
			if !s.sessions.validCSRF(sess, r.PostFormValue("csrf")) {
				s.renderError(w, r, http.StatusForbidden,
					"Request rejected: the CSRF security token is invalid or missing.")
				return
			}
		}

		next.ServeHTTP(w, r)
	})
}

// clientIP returns the request's source address without the port. The demo
// listens directly (no reverse proxy), so RemoteAddr is authoritative.
func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// allowPost applies a small, fixed-window limit to state-changing requests.
// Limits are per client IP and per bucket; they are intentionally generous so
// normal use is unaffected. See ratelimit.go for why this is demo-grade.
func (s *Server) allowPost(r *http.Request) bool {
	ip := clientIP(r)
	if !s.limiter.allow("post|"+ip, 120, time.Minute) {
		return false
	}
	var bucket string
	var limit int
	switch {
	case r.URL.Path == "/admin/login":
		bucket, limit = "login", 10
	case r.URL.Path == "/vote":
		bucket, limit = "vote", 20
	case r.URL.Path == "/verify":
		bucket, limit = "verify", 10
	case strings.HasPrefix(r.URL.Path, "/admin/demos/"):
		bucket, limit = "demo", 20
	default:
		return true
	}
	return s.limiter.allow(bucket+"|"+ip, limit, time.Minute)
}

// counts is the aggregate participation block shown on the status page.
type counts struct {
	Voters  int
	Ballots int
}

// resultRow is one candidate's presentation row on the results page. It holds
// only aggregate counts, never voter identity or an individual ballot.
type resultRow struct {
	ID    string
	Name  string
	Votes int
}

// pageData is the single view model passed to every template.
type pageData struct {
	Title      string
	Nav        string
	Admin      bool
	CSRF       string
	Flash      string
	FlashKind  string
	Notice     string
	Error      string
	ErrorKind  string
	ErrorField string
	// VerificationStatus is the outcome of the most recent completed
	// verification after the election closed: "PASSED", "FAILED" or "".
	VerificationStatus string
	// HideErrorBanner is set on standalone error pages, which show the message
	// in their own card instead of the shared banner.
	HideErrorBanner bool

	Election   *model.Election
	Candidates []model.Candidate
	Counts     *counts
	Tally      *model.TallyResult
	Results    []resultRow
	BarMax     int
	Report     *model.VerificationReport
	Voters     []model.Voter
	Events     []model.AuditEvent
	Configured bool
	Output     string
	Demo       string
}

// baseData collects the values every page needs and consumes the one-shot
// flash message.
func (s *Server) baseData(r *http.Request) pageData {
	sess := sessionFrom(r)
	msg, kind := s.sessions.popFlash(sess)
	return pageData{
		CSRF:      s.sessions.csrf(sess),
		Admin:     s.sessions.isAdmin(sess),
		Flash:     msg,
		FlashKind: kind,
	}
}

func (s *Server) render(w http.ResponseWriter, name string, data pageData) {
	s.renderStatus(w, http.StatusOK, name, data)
}

func (s *Server) renderStatus(w http.ResponseWriter, status int, name string, data pageData) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if err := s.templates.ExecuteTemplate(w, name, data); err != nil {
		log.Printf("web: render %s: %v", name, err)
	}
}

func (s *Server) renderError(w http.ResponseWriter, r *http.Request, status int, msg string) {
	d := s.baseData(r)
	d.Title = "Error"
	d.Error = msg
	d.ErrorKind = flashError
	d.HideErrorBanner = true
	s.renderStatus(w, status, "error", d)
}

// redirectFlash stores a one-shot message and redirects (POST/redirect/GET),
// so a browser refresh cannot replay the previous mutation.
func (s *Server) redirectFlash(w http.ResponseWriter, r *http.Request, path, msg, kind string) {
	s.sessions.setFlash(sessionFrom(r), msg, kind)
	http.Redirect(w, r, path, http.StatusSeeOther)
}
