package web

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"net/http"
	"sync"
	"time"
)

// sessionCookieName is the browser cookie that carries the session ID.
const sessionCookieName = "votara_session"

// maxSessions bounds memory use. Under a flood, the oldest-expiring
// non-admin sessions are evicted so the administrator page stays available.
const maxSessions = 8192

// session is one browser session. The CSRF token is bound to the session so a
// form posted from another site cannot reuse an authenticated cookie.
type session struct {
	id        string
	csrf      string
	admin     bool
	flash     string
	flashKind string
	expires   time.Time
}

// sessionStore keeps sessions in memory. A VOTARA web server is a local
// single-instance demo; persistent sessions would add storage without teaching
// anything the project does not already demonstrate.
type sessionStore struct {
	mu        sync.Mutex
	m         map[string]*session
	ttl       time.Duration
	lastSweep time.Time
}

func newSessionStore(ttl time.Duration) *sessionStore {
	return &sessionStore{m: make(map[string]*session), ttl: ttl, lastSweep: time.Now()}
}

// sweepLocked removes expired sessions. Without this, an unauthenticated
// client that never returns its cookie would leave one dead session per
// request in memory forever (a simple memory-growth denial of service).
func (ss *sessionStore) sweepLocked(now time.Time) {
	for id, sess := range ss.m {
		if !now.Before(sess.expires) {
			delete(ss.m, id)
		}
	}
	ss.lastSweep = now
}

// randomToken returns 32 cryptographically random bytes, hex-encoded.
func randomToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func newSession(ttl time.Duration) (*session, error) {
	id, err := randomToken()
	if err != nil {
		return nil, err
	}
	csrf, err := randomToken()
	if err != nil {
		return nil, err
	}
	return &session{
		id:      id,
		csrf:    csrf,
		expires: time.Now().Add(ttl),
	}, nil
}

// get returns the session named by the request cookie, or creates a fresh
// anonymous one. The boolean reports whether a new cookie must be sent.
func (ss *sessionStore) get(r *http.Request) (*session, bool, error) {
	if c, err := r.Cookie(sessionCookieName); err == nil && c.Value != "" {
		now := time.Now()
		ss.mu.Lock()
		if sess, ok := ss.m[c.Value]; ok && now.Before(sess.expires) {
			sess.expires = now.Add(ss.ttl)
			ss.mu.Unlock()
			return sess, false, nil
		}
		delete(ss.m, c.Value)
		ss.mu.Unlock()
	}

	sess, err := newSession(ss.ttl)
	if err != nil {
		return nil, false, err
	}
	now := time.Now()
	ss.mu.Lock()
	if now.Sub(ss.lastSweep) >= time.Minute {
		ss.sweepLocked(now)
	}
	if len(ss.m) >= maxSessions {
		for id, old := range ss.m {
			if !old.admin {
				delete(ss.m, id)
				break
			}
		}
	}
	if len(ss.m) >= maxSessions {
		ss.mu.Unlock()
		return nil, false, errors.New("session store is full")
	}
	ss.m[sess.id] = sess
	ss.mu.Unlock()
	return sess, true, nil
}

// setCookie sends the session cookie. Secure is intentionally unset because
// the demo runs over plain HTTP on localhost; deploy behind TLS otherwise.
func (ss *sessionStore) setCookie(w http.ResponseWriter, sess *session) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    sess.id,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
}

// rotate replaces old with a fresh session ID. It is called on login and
// logout so a session ID known before authentication cannot become an
// authenticated session (session fixation).
func (ss *sessionStore) rotate(w http.ResponseWriter, old *session, admin bool) (*session, error) {
	fresh, err := newSession(ss.ttl)
	if err != nil {
		return nil, err
	}
	fresh.admin = admin

	ss.mu.Lock()
	delete(ss.m, old.id)
	ss.m[fresh.id] = fresh
	ss.mu.Unlock()

	ss.setCookie(w, fresh)
	return fresh, nil
}

func (ss *sessionStore) isAdmin(sess *session) bool {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	return sess.admin
}

func (ss *sessionStore) csrf(sess *session) string {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	return sess.csrf
}

func (ss *sessionStore) validCSRF(sess *session, token string) bool {
	ss.mu.Lock()
	want := sess.csrf
	ss.mu.Unlock()
	if want == "" || token == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(want), []byte(token)) == 1
}

func (ss *sessionStore) setFlash(sess *session, msg, kind string) {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	sess.flash = msg
	sess.flashKind = kind
}

func (ss *sessionStore) popFlash(sess *session) (string, string) {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	msg, kind := sess.flash, sess.flashKind
	sess.flash, sess.flashKind = "", ""
	return msg, kind
}
