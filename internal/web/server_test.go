package web

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"votara/internal/model"
	"votara/internal/store"
	"votara/internal/voting"
)

type testEnv struct {
	server *httptest.Server
	svc    *voting.Service
	client *http.Client
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()

	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatalf("store.New: %v", err)
	}
	lock, err := st.AcquireLock()
	if err != nil {
		t.Fatalf("AcquireLock: %v", err)
	}
	t.Cleanup(func() { _ = lock.Release() })

	svc := voting.New(st)
	srv, err := New(svc)
	if err != nil {
		t.Fatalf("web.New: %v", err)
	}
	hs := httptest.NewServer(srv.Handler())
	t.Cleanup(hs.Close)

	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("cookiejar.New: %v", err)
	}
	return &testEnv{
		server: hs,
		svc:    svc,
		client: &http.Client{Jar: jar},
	}
}

func (e *testEnv) get(t *testing.T, path string) string {
	t.Helper()
	resp, err := e.client.Get(e.server.URL + path)
	if err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read GET %s: %v", path, err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET %s: status %d: %s", path, resp.StatusCode, truncate(string(body)))
	}
	return string(body)
}

// post returns the response body after following redirects. Callers that need
// the status code use postStatus.
func (e *testEnv) post(t *testing.T, path string, form url.Values) string {
	t.Helper()
	_, body := e.postStatus(t, path, form)
	return body
}

func (e *testEnv) postStatus(t *testing.T, path string, form url.Values) (int, string) {
	t.Helper()
	resp, err := e.client.PostForm(e.server.URL+path, form)
	if err != nil {
		t.Fatalf("POST %s: %v", path, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read POST %s: %v", path, err)
	}
	return resp.StatusCode, string(body)
}

var csrfPattern = regexp.MustCompile(`name="csrf" value="([^"]+)"`)

func csrfFrom(t *testing.T, body string) string {
	t.Helper()
	m := csrfPattern.FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("no CSRF token in page: %s", truncate(body))
	}
	return m[1]
}

func truncate(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 500 {
		return s[:500] + "..."
	}
	return s
}

// adminLogin sets up the administrator on first use and logs in.
func adminLogin(t *testing.T, env *testEnv) string {
	t.Helper()
	body := env.get(t, "/admin/login")
	csrf := csrfFrom(t, body)

	body = env.post(t, "/admin/login", url.Values{
		"csrf":     {csrf},
		"password": {"correct horse battery"},
		"confirm":  {"correct horse battery"},
	})
	if !strings.Contains(body, "Admin dashboard") {
		t.Fatalf("login did not reach dashboard: %s", truncate(body))
	}
	return csrfFrom(t, body)
}

func TestElectionLifecycle(t *testing.T) {
	env := newTestEnv(t)

	body := env.get(t, "/admin/login")
	if !strings.Contains(body, "First-run administrator setup") {
		t.Fatalf("expected first-run setup: %s", truncate(body))
	}
	csrf := csrfFrom(t, body)

	body = env.post(t, "/admin/login", url.Values{
		"csrf":     {csrf},
		"password": {"correct horse battery"},
		"confirm":  {"correct horse battery"},
	})
	if !strings.Contains(body, "Admin dashboard") {
		t.Fatalf("login failed: %s", truncate(body))
	}
	csrf = csrfFrom(t, body)

	body = env.post(t, "/admin/election", url.Values{
		"csrf":  {csrf},
		"title": {"Test Election"},
	})
	if !strings.Contains(body, "Election ELEC-001 created") {
		t.Fatalf("election not created: %s", truncate(body))
	}

	body = env.post(t, "/admin/candidates", url.Values{
		"csrf": {csrf},
		"id":   {"CAND01"},
		"name": {"Alice"},
	})
	if !strings.Contains(body, "Alice") {
		t.Fatalf("candidate not added: %s", truncate(body))
	}
	env.post(t, "/admin/candidates", url.Values{
		"csrf": {csrf},
		"id":   {"CAND02"},
		"name": {"Bob"},
	})

	body = env.post(t, "/admin/voters", url.Values{
		"csrf": {csrf},
		"id":   {"USER001"},
		"name": {"Voter One"},
		"pin":  {"1234"},
	})
	if !strings.Contains(body, "USER001") {
		t.Fatalf("voter not registered: %s", truncate(body))
	}

	body = env.post(t, "/admin/open", url.Values{"csrf": {csrf}})
	if !strings.Contains(body, "candidate list is now frozen") {
		t.Fatalf("election not opened: %s", truncate(body))
	}

	body = env.get(t, "/vote")
	if !strings.Contains(body, "Alice") || !strings.Contains(body, "Bob") {
		t.Fatalf("vote page is missing candidates: %s", truncate(body))
	}

	body = env.post(t, "/vote", url.Values{
		"csrf":      {csrf},
		"user_id":   {"USER001"},
		"pin":       {"1234"},
		"candidate": {"CAND01"},
	})
	if !strings.Contains(body, "Vote accepted") || !strings.Contains(body, "Ballot receipt") {
		t.Fatalf("vote was not accepted: %s", truncate(body))
	}

	body = env.post(t, "/vote", url.Values{
		"csrf":      {csrf},
		"user_id":   {"USER001"},
		"pin":       {"1234"},
		"candidate": {"CAND01"},
	})
	if !strings.Contains(body, "Duplicate vote detected") || !strings.Contains(body, "flash-blocked") {
		t.Fatalf("duplicate vote was not blocked in amber: %s", truncate(body))
	}

	body = env.post(t, "/admin/demos/duplicate", url.Values{
		"csrf":      {csrf},
		"user_id":   {"USER001"},
		"pin":       {"1234"},
		"candidate": {"CAND01"},
	})
	if !strings.Contains(body, "Duplicate vote detected.") {
		t.Fatalf("duplicate demonstration did not report the block: %s", truncate(body))
	}

	body = env.post(t, "/admin/close", url.Values{"csrf": {csrf}})
	if !strings.Contains(body, "No further votes will be accepted") {
		t.Fatalf("election not closed: %s", truncate(body))
	}

	body = env.get(t, "/results")
	if !strings.Contains(body, "Accepted ballots") {
		t.Fatalf("results page missing totals: %s", truncate(body))
	}

	result, err := env.svc.Tally()
	if err != nil {
		t.Fatalf("Tally: %v", err)
	}
	if result.Accepted != 1 || result.Counts["CAND01"] != 1 {
		t.Fatalf("unexpected tally: %+v", result)
	}

	body = env.post(t, "/verify", url.Values{"csrf": {csrf}})
	if !strings.Contains(body, "FINAL RESULT: ELECTION VERIFICATION PASSED") {
		t.Fatalf("verification did not pass: %s", truncate(body))
	}

	body = env.get(t, "/admin/audit")
	for _, want := range []string{"VOTE_CAST", "DUPLICATE_VOTE_BLOCKED", "VERIFICATION_COMPLETED"} {
		if !strings.Contains(body, want) {
			t.Fatalf("audit page missing %s: %s", want, truncate(body))
		}
	}
}

func TestAdminPagesRequireLogin(t *testing.T) {
	env := newTestEnv(t)

	body := env.get(t, "/admin")
	if !strings.Contains(body, "First-run administrator setup") {
		t.Fatalf("admin page did not redirect to login: %s", truncate(body))
	}

	body = env.get(t, "/admin/demos")
	if !strings.Contains(body, "First-run administrator setup") {
		t.Fatalf("demo page did not require login: %s", truncate(body))
	}

	// Configuring an admin is not the same as logging in.
	if err := env.svc.SetupAdmin("correct horse battery"); err != nil {
		t.Fatalf("SetupAdmin: %v", err)
	}
	body = env.get(t, "/admin")
	if !strings.Contains(body, "Administrator login") || strings.Contains(body, "Admin dashboard") {
		t.Fatalf("admin page was reachable without a login: %s", truncate(body))
	}
}

func TestLogoutEndsAdminSession(t *testing.T) {
	env := newTestEnv(t)
	csrf := adminLogin(t, env)

	body := env.post(t, "/admin/logout", url.Values{"csrf": {csrf}})
	if !strings.Contains(body, "Logged out.") {
		t.Fatalf("logout flash missing: %s", truncate(body))
	}

	body = env.get(t, "/admin")
	if !strings.Contains(body, "Administrator login") {
		t.Fatalf("admin page stayed reachable after logout: %s", truncate(body))
	}
}

func TestPostRequiresCSRF(t *testing.T) {
	env := newTestEnv(t)
	env.get(t, "/")

	status, body := env.postStatus(t, "/admin/logout", url.Values{})
	if status != http.StatusForbidden {
		t.Fatalf("POST without CSRF: status %d, want 403: %s", status, truncate(body))
	}
	if !strings.Contains(body, "CSRF") {
		t.Fatalf("403 did not mention CSRF: %s", truncate(body))
	}
	if !strings.Contains(body, "error-card") {
		t.Fatalf("CSRF error page is not styled red: %s", truncate(body))
	}
}

func TestBadAdminPasswordRejected(t *testing.T) {
	env := newTestEnv(t)
	if err := env.svc.SetupAdmin("correct horse battery"); err != nil {
		t.Fatalf("SetupAdmin: %v", err)
	}

	body := env.get(t, "/admin/login")
	csrf := csrfFrom(t, body)
	status, body := env.postStatus(t, "/admin/login", url.Values{
		"csrf":     {csrf},
		"password": {"wrong password"},
	})
	if status != http.StatusUnauthorized {
		t.Fatalf("wrong password: status %d, want 401: %s", status, truncate(body))
	}
	if !strings.Contains(body, "Invalid administrator password") {
		t.Fatalf("wrong password was not rejected: %s", truncate(body))
	}
	if !strings.Contains(body, "flash-error") || !strings.Contains(body, "input-error") {
		t.Fatalf("wrong password was not displayed as a red field error: %s", truncate(body))
	}

	body = env.get(t, "/admin")
	if !strings.Contains(body, "Administrator login") {
		t.Fatalf("failed login produced an admin session: %s", truncate(body))
	}
}

func TestSetupPasswordErrorsAreRed(t *testing.T) {
	env := newTestEnv(t)
	body := env.get(t, "/admin/login")
	csrf := csrfFrom(t, body)

	// Mismatched confirmation.
	status, body := env.postStatus(t, "/admin/login", url.Values{
		"csrf":     {csrf},
		"password": {"correct horse battery"},
		"confirm":  {"different password"},
	})
	if status != http.StatusBadRequest {
		t.Fatalf("password mismatch: status %d, want 400: %s", status, truncate(body))
	}
	if !strings.Contains(body, "Passwords do not match.") ||
		!strings.Contains(body, "flash-error") ||
		!strings.Contains(body, "input-error") {
		t.Fatalf("password mismatch was not displayed as a red field error: %s", truncate(body))
	}

	// Too short. The test bypasses the browser's minlength attribute, so this
	// exercises the server-side validation path.
	status, body = env.postStatus(t, "/admin/login", url.Values{
		"csrf":     {csrf},
		"password": {"short"},
		"confirm":  {"short"},
	})
	if status != http.StatusBadRequest {
		t.Fatalf("short password: status %d, want 400: %s", status, truncate(body))
	}
	if !strings.Contains(body, "Administrator password must be at least 8 characters") {
		t.Fatalf("short-password message missing: %s", truncate(body))
	}
	if !strings.Contains(body, "flash-error") || !strings.Contains(body, `aria-invalid="true"`) {
		t.Fatalf("short-password error was not displayed as a red field error: %s", truncate(body))
	}
}

func TestAdminValidationErrorsAreRed(t *testing.T) {
	env := newTestEnv(t)
	csrf := adminLogin(t, env)

	body := env.post(t, "/admin/election", url.Values{
		"csrf":  {csrf},
		"title": {"Validation Test"},
	})
	if !strings.Contains(body, "Election ELEC-001 created") {
		t.Fatalf("election not created: %s", truncate(body))
	}

	body = env.post(t, "/admin/candidates", url.Values{
		"csrf": {csrf},
		"id":   {"!"},
		"name": {"Alice"},
	})
	if !strings.Contains(body, "flash-error") {
		t.Fatalf("candidate validation error is not red: %s", truncate(body))
	}
	if !strings.Contains(body, "Candidate ID must be 2-32 letters") {
		t.Fatalf("candidate validation message missing: %s", truncate(body))
	}
}

func TestDuplicateVoteStaysAmber(t *testing.T) {
	env := newTestEnv(t)
	setupFixtureElection(t, env)
	if _, err := env.svc.OpenElection(); err != nil {
		t.Fatalf("OpenElection: %v", err)
	}

	body := env.get(t, "/admin/login")
	csrf := csrfFrom(t, body)
	vote := url.Values{
		"csrf":      {csrf},
		"user_id":   {"USER001"},
		"pin":       {"1234"},
		"candidate": {"CAND01"},
	}

	body = env.post(t, "/vote", vote)
	if !strings.Contains(body, "Vote accepted") {
		t.Fatalf("first vote was not accepted: %s", truncate(body))
	}

	body = env.post(t, "/vote", vote)
	if !strings.Contains(body, "Duplicate vote detected") {
		t.Fatalf("duplicate vote was not rejected: %s", truncate(body))
	}
	if !strings.Contains(body, "flash-blocked") {
		t.Fatalf("duplicate vote is not amber: %s", truncate(body))
	}
	if strings.Contains(body, "flash-error") {
		t.Fatalf("duplicate vote must not be styled as a red input error: %s", truncate(body))
	}
}

func TestVoteRequiresOpenElection(t *testing.T) {
	env := newTestEnv(t)
	setupFixtureElection(t, env)

	body := env.get(t, "/admin/login")
	csrf := csrfFrom(t, body)
	body = env.post(t, "/vote", url.Values{
		"csrf":      {csrf},
		"user_id":   {"USER001"},
		"pin":       {"1234"},
		"candidate": {"CAND01"},
	})
	if !strings.Contains(body, "Election is not open yet") {
		t.Fatalf("vote before opening was not rejected: %s", truncate(body))
	}
}

func TestResultsRequireClosedElection(t *testing.T) {
	env := newTestEnv(t)
	setupFixtureElection(t, env)
	if _, err := env.svc.OpenElection(); err != nil {
		t.Fatalf("OpenElection: %v", err)
	}

	body := env.get(t, "/results")
	if !strings.Contains(body, "Results are available after the election is closed") {
		t.Fatalf("results were exposed before closing: %s", truncate(body))
	}
}

func TestTamperDemosDetectAndRestore(t *testing.T) {
	env := newTestEnv(t)
	csrf := adminLogin(t, env)

	env.post(t, "/admin/election", url.Values{"csrf": {csrf}, "title": {"Tamper Test"}})
	env.post(t, "/admin/candidates", url.Values{
		"csrf": {csrf}, "id": {"CAND01"}, "name": {"Alice"},
	})
	env.post(t, "/admin/voters", url.Values{
		"csrf": {csrf}, "id": {"USER001"}, "name": {"Voter"}, "pin": {"1234"},
	})
	env.post(t, "/admin/open", url.Values{"csrf": {csrf}})
	env.post(t, "/vote", url.Values{
		"csrf": {csrf}, "user_id": {"USER001"}, "pin": {"1234"}, "candidate": {"CAND01"},
	})
	env.post(t, "/admin/close", url.Values{"csrf": {csrf}})

	body := env.post(t, "/admin/demos/tamper-ballot", url.Values{"csrf": {csrf}})
	if !strings.Contains(body, "Ballot integrity check failed") {
		t.Fatalf("ballot tampering was not detected: %s", truncate(body))
	}
	report, err := env.svc.Verify()
	if err != nil {
		t.Fatalf("Verify after ballot restore: %v", err)
	}
	if !report.Passed {
		t.Fatalf("election did not verify after ballot restore: %+v", report.Checks)
	}

	body = env.post(t, "/admin/demos/tamper-audit", url.Values{"csrf": {csrf}})
	if !strings.Contains(body, "Audit chain integrity failed") {
		t.Fatalf("audit tampering was not detected: %s", truncate(body))
	}
	report, err = env.svc.Verify()
	if err != nil {
		t.Fatalf("Verify after audit restore: %v", err)
	}
	if !report.Passed {
		t.Fatalf("election did not verify after audit restore: %+v", report.Checks)
	}
}

// setupFixtureElection prepares a CREATED election with one candidate and one
// voter through the service, for tests focused on a single HTTP behaviour.
func setupFixtureElection(t *testing.T, env *testEnv) {
	t.Helper()
	if err := env.svc.SetupAdmin("correct horse battery"); err != nil {
		t.Fatalf("SetupAdmin: %v", err)
	}
	if err := env.svc.Login("correct horse battery"); err != nil {
		t.Fatalf("Login: %v", err)
	}
	if _, err := env.svc.CreateElection("Fixture Election"); err != nil {
		t.Fatalf("CreateElection: %v", err)
	}
	if _, err := env.svc.AddCandidate("CAND01", "Alice"); err != nil {
		t.Fatalf("AddCandidate: %v", err)
	}
	if _, err := env.svc.RegisterVoter("USER001", "Voter One", "1234"); err != nil {
		t.Fatalf("RegisterVoter: %v", err)
	}
}

// ---------------------------------------------------------------------------
// Web security hardening tests
// ---------------------------------------------------------------------------

func TestSecurityHeadersArePresent(t *testing.T) {
	env := newTestEnv(t)
	resp, err := env.client.Get(env.server.URL + "/")
	if err != nil {
		t.Fatalf("GET /: %v", err)
	}
	defer resp.Body.Close()

	want := map[string]string{
		"X-Content-Type-Options":       "nosniff",
		"X-Frame-Options":              "DENY",
		"Referrer-Policy":              "no-referrer",
		"Cross-Origin-Opener-Policy":   "same-origin",
		"Cross-Origin-Resource-Policy": "same-origin",
		"Cache-Control":                "no-store",
	}
	for header, value := range want {
		if got := resp.Header.Get(header); got != value {
			t.Fatalf("%s = %q, want %q", header, got, value)
		}
	}
	csp := resp.Header.Get("Content-Security-Policy")
	for _, fragment := range []string{"default-src 'self'", "script-src 'none'", "frame-ancestors 'none'", "form-action 'self'"} {
		if !strings.Contains(csp, fragment) {
			t.Fatalf("CSP %q is missing %q", csp, fragment)
		}
	}
	if pp := resp.Header.Get("Permissions-Policy"); !strings.Contains(pp, "camera=()") {
		t.Fatalf("Permissions-Policy missing: %q", pp)
	}
}

func TestSessionCookieIsHttpOnlyAndSameSite(t *testing.T) {
	env := newTestEnv(t)
	resp, err := env.client.Get(env.server.URL + "/")
	if err != nil {
		t.Fatalf("GET /: %v", err)
	}
	defer resp.Body.Close()

	var found *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == sessionCookieName {
			found = c
		}
	}
	if found == nil {
		t.Fatal("no session cookie was set")
	}
	if !found.HttpOnly {
		t.Fatal("session cookie is not HttpOnly")
	}
	if found.SameSite != http.SameSiteLaxMode {
		t.Fatalf("SameSite = %v, want Lax", found.SameSite)
	}
	if found.Path != "/" {
		t.Fatalf("cookie path = %q, want /", found.Path)
	}
}

func TestInvalidSessionCookieFallsBackToLogin(t *testing.T) {
	env := newTestEnv(t)
	if err := env.svc.SetupAdmin("correct horse battery"); err != nil {
		t.Fatalf("SetupAdmin: %v", err)
	}

	u, _ := url.Parse(env.server.URL)
	jar, _ := cookiejar.New(nil)
	jar.SetCookies(u, []*http.Cookie{{Name: sessionCookieName, Value: strings.Repeat("f", 64)}})
	client := &http.Client{Jar: jar}

	resp, err := client.Get(env.server.URL + "/admin")
	if err != nil {
		t.Fatalf("GET /admin: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(body), "Administrator login") {
		t.Fatalf("bogus session cookie reached admin page: %s", truncate(string(body)))
	}
}

func TestUnauthorizedAdminPostDoesNotMutate(t *testing.T) {
	env := newTestEnv(t)

	body := env.get(t, "/admin/login")
	csrf := csrfFrom(t, body)

	// A valid CSRF token is not authorization: the web session is checked
	// server-side before any admin handler runs.
	body = env.post(t, "/admin/election", url.Values{
		"csrf":  {csrf},
		"title": {"Attacker Election"},
	})
	if !strings.Contains(body, "First-run administrator setup") &&
		!strings.Contains(body, "Administrator login") {
		t.Fatalf("unauthenticated admin POST did not redirect to login: %s", truncate(body))
	}

	if _, err := env.svc.Status(); err == nil {
		t.Fatal("unauthenticated admin POST created an election")
	}
}

func TestLogoutInvalidatesOldSessionCookie(t *testing.T) {
	env := newTestEnv(t)
	csrf := adminLogin(t, env)

	u, _ := url.Parse(env.server.URL)
	var adminCookie *http.Cookie
	for _, c := range env.client.Jar.Cookies(u) {
		if c.Name == sessionCookieName {
			adminCookie = c
		}
	}
	if adminCookie == nil {
		t.Fatal("no authenticated session cookie found")
	}

	env.post(t, "/admin/logout", url.Values{"csrf": {csrf}})

	// Replay the cookie that was valid before logout.
	jar, _ := cookiejar.New(nil)
	jar.SetCookies(u, []*http.Cookie{adminCookie})
	replay := &http.Client{Jar: jar}
	resp, err := replay.Get(env.server.URL + "/admin")
	if err != nil {
		t.Fatalf("GET /admin with old cookie: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(body), "Administrator login") {
		t.Fatalf("old session cookie still reached the dashboard: %s", truncate(string(body)))
	}
}

func TestLoginIsRateLimited(t *testing.T) {
	env := newTestEnv(t)
	if err := env.svc.SetupAdmin("correct horse battery"); err != nil {
		t.Fatalf("SetupAdmin: %v", err)
	}

	csrf := csrfFrom(t, env.get(t, "/admin/login"))
	var lastStatus int
	for i := 0; i < 11; i++ {
		lastStatus, _ = env.postStatus(t, "/admin/login", url.Values{
			"csrf":     {csrf},
			"password": {"wrong password"},
		})
	}
	if lastStatus != http.StatusTooManyRequests {
		t.Fatalf("status after 11 failed logins = %d, want 429", lastStatus)
	}
}

func TestVerificationIsRateLimited(t *testing.T) {
	env := newTestEnv(t)
	csrf := csrfFrom(t, env.get(t, "/admin/login"))

	var lastStatus int
	for i := 0; i < 11; i++ {
		lastStatus, _ = env.postStatus(t, "/verify", url.Values{"csrf": {csrf}})
	}
	if lastStatus != http.StatusTooManyRequests {
		t.Fatalf("status after 11 verify requests = %d, want 429", lastStatus)
	}
}

func TestOversizedBodyIsRejected(t *testing.T) {
	env := newTestEnv(t)
	csrf := csrfFrom(t, env.get(t, "/admin/login"))

	huge := "csrf=" + url.QueryEscape(csrf) + "&x=" + strings.Repeat("a", 2<<20)
	req, err := http.NewRequest(http.MethodPost, env.server.URL+"/vote", strings.NewReader(huge))
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := env.client.Do(req)
	if err != nil {
		t.Fatalf("POST oversized: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("oversized body status = %d, want 413: %s", resp.StatusCode, truncate(string(body)))
	}
}

func TestUnexpectedMethodsAreRejected(t *testing.T) {
	env := newTestEnv(t)
	csrf := csrfFrom(t, env.get(t, "/admin/login"))

	resp, err := env.client.Get(env.server.URL + "/admin/logout")
	if err != nil {
		t.Fatalf("GET /admin/logout: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("GET /admin/logout status = %d, want 405", resp.StatusCode)
	}

	status, _ := env.postStatus(t, "/results", url.Values{"csrf": {csrf}})
	if status != http.StatusMethodNotAllowed {
		t.Fatalf("POST /results status = %d, want 405", status)
	}
}

func TestStoredTextIsHTMLEscaped(t *testing.T) {
	env := newTestEnv(t)
	csrf := adminLogin(t, env)

	payload := "<script>alert('xss')</script>"
	env.post(t, "/admin/election", url.Values{"csrf": {csrf}, "title": {payload}})
	env.post(t, "/admin/candidates", url.Values{
		"csrf": {csrf}, "id": {"CAND01"}, "name": {"<img src=x onerror=alert(1)>"},
	})

	for _, path := range []string{"/", "/admin"} {
		body := env.get(t, path)
		if strings.Contains(body, "<script>alert('xss')</script>") {
			t.Fatalf("%s rendered the election title unescaped", path)
		}
		if strings.Contains(body, "<img src=x onerror=alert(1)>") {
			t.Fatalf("%s rendered the candidate name unescaped", path)
		}
		if !strings.Contains(body, "&lt;script&gt;") {
			t.Fatalf("%s did not render the escaped title: %s", path, truncate(body))
		}
	}
}

func TestServerSideLengthLimits(t *testing.T) {
	env := newTestEnv(t)
	csrf := adminLogin(t, env)

	longTitle := strings.Repeat("a", 500)
	body := env.post(t, "/admin/election", url.Values{"csrf": {csrf}, "title": {longTitle}})
	if !strings.Contains(body, "at most 120 characters") || !strings.Contains(body, "flash-error") {
		t.Fatalf("oversized election title was not rejected cleanly: %s", truncate(body))
	}
	if _, err := env.svc.Status(); err == nil {
		t.Fatal("oversized election title was stored")
	}

	env.post(t, "/admin/election", url.Values{"csrf": {csrf}, "title": {"Valid"}})
	body = env.post(t, "/admin/candidates", url.Values{
		"csrf": {csrf}, "id": {"CAND01"}, "name": {strings.Repeat("n", 500)},
	})
	if !strings.Contains(body, "at most 120 characters") {
		t.Fatalf("oversized candidate name was not rejected: %s", truncate(body))
	}
}

func TestPrivateKeysAreNeverRendered(t *testing.T) {
	env := newTestEnv(t)
	csrf := adminLogin(t, env)

	env.post(t, "/admin/election", url.Values{"csrf": {csrf}, "title": {"Key Exposure Test"}})
	env.post(t, "/admin/candidates", url.Values{"csrf": {csrf}, "id": {"CAND01"}, "name": {"Alice"}})
	env.post(t, "/admin/voters", url.Values{"csrf": {csrf}, "id": {"USER001"}, "name": {"Voter"}, "pin": {"1234"}})
	env.post(t, "/admin/open", url.Values{"csrf": {csrf}})
	env.post(t, "/vote", url.Values{"csrf": {csrf}, "user_id": {"USER001"}, "pin": {"1234"}, "candidate": {"CAND01"}})
	env.post(t, "/admin/close", url.Values{"csrf": {csrf}})

	raw, err := os.ReadFile(filepath.Join(env.svc.DataDir(), "keys", "election.keys.json"))
	if err != nil {
		t.Fatalf("read keys: %v", err)
	}
	var keys model.ElectionKeys
	if err := json.Unmarshal(raw, &keys); err != nil {
		t.Fatalf("parse keys: %v", err)
	}
	if keys.PrivateKey == "" || keys.SigningPrivateKey == "" {
		t.Fatal("test setup did not produce private keys")
	}

	pages := make([]string, 0, 8)
	for _, path := range []string{"/", "/vote", "/results", "/admin", "/admin/voters", "/admin/audit", "/admin/demos"} {
		pages = append(pages, env.get(t, path))
	}
	status, verifyBody := env.postStatus(t, "/verify", url.Values{"csrf": {csrf}})
	if status != http.StatusOK {
		t.Fatalf("verify status = %d", status)
	}
	pages = append(pages, verifyBody)

	for i, body := range pages {
		for _, secret := range []string{keys.PrivateKey, keys.SigningPrivateKey, "private_key", "signing_private_key", "BEGIN PRIVATE KEY"} {
			if strings.Contains(body, secret) {
				t.Fatalf("page %d leaked key material %q", i, secret)
			}
		}
	}
}

func TestStaticAssetDoesNotCreateSession(t *testing.T) {
	env := newTestEnv(t)
	req, _ := http.NewRequest(http.MethodGet, env.server.URL+"/static/style.css", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET static: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("static status = %d", resp.StatusCode)
	}
	for _, c := range resp.Cookies() {
		if c.Name == sessionCookieName {
			t.Fatal("static asset response created a session cookie")
		}
	}
}

func TestLoginRotatesSessionID(t *testing.T) {
	env := newTestEnv(t)

	// Force an anonymous session before login.
	env.get(t, "/admin/login")
	u, _ := url.Parse(env.server.URL)
	before := ""
	for _, c := range env.client.Jar.Cookies(u) {
		if c.Name == sessionCookieName {
			before = c.Value
		}
	}
	if before == "" {
		t.Fatal("no anonymous session cookie")
	}

	adminLogin(t, env)

	after := ""
	for _, c := range env.client.Jar.Cookies(u) {
		if c.Name == sessionCookieName {
			after = c.Value
		}
	}
	if after == "" {
		t.Fatal("no session cookie after login")
	}
	if before == after {
		t.Fatal("session ID was not rotated on login")
	}
}

func TestResultsShowsRealVerificationStatus(t *testing.T) {
	env := newTestEnv(t)
	csrf := adminLogin(t, env)

	env.post(t, "/admin/election", url.Values{"csrf": {csrf}, "title": {"Status Test"}})
	env.post(t, "/admin/candidates", url.Values{
		"csrf": {csrf}, "id": {"CAND01"}, "name": {"Alice"},
	})
	env.post(t, "/admin/voters", url.Values{
		"csrf": {csrf}, "id": {"USER001"}, "name": {"Voter"}, "pin": {"1234"},
	})
	env.post(t, "/admin/open", url.Values{"csrf": {csrf}})
	env.post(t, "/vote", url.Values{
		"csrf": {csrf}, "user_id": {"USER001"}, "pin": {"1234"}, "candidate": {"CAND01"},
	})
	env.post(t, "/admin/close", url.Values{"csrf": {csrf}})

	before, err := env.svc.AuditEvents()
	if err != nil {
		t.Fatalf("AuditEvents: %v", err)
	}
	body := env.get(t, "/results")
	after, err := env.svc.AuditEvents()
	if err != nil {
		t.Fatalf("AuditEvents: %v", err)
	}
	if len(before) != len(after) {
		t.Fatalf("GET /results wrote %d audit events", len(after)-len(before))
	}
	if !strings.Contains(body, "Verification has not been run yet.") {
		t.Fatalf("results claimed a verification state that was never recorded: %s", truncate(body))
	}

	env.post(t, "/verify", url.Values{"csrf": {csrf}})

	body = env.get(t, "/results")
	if !strings.Contains(body, "ELECTION VERIFICATION PASSED") {
		t.Fatalf("results did not show the real PASSED outcome: %s", truncate(body))
	}
}

func TestVoteErrorsDistinguishUserIDFromPIN(t *testing.T) {
	env := newTestEnv(t)
	setupFixtureElection(t, env)
	if _, err := env.svc.OpenElection(); err != nil {
		t.Fatalf("OpenElection: %v", err)
	}
	csrf := csrfFrom(t, env.get(t, "/admin/login"))

	body := env.post(t, "/vote", url.Values{
		"csrf": {csrf}, "user_id": {"USER999"}, "pin": {"1234"}, "candidate": {"CAND01"},
	})
	if !strings.Contains(body, "Incorrect User ID") {
		t.Fatalf("unknown User ID did not produce %q: %s", "Incorrect User ID", truncate(body))
	}

	body = env.post(t, "/vote", url.Values{
		"csrf": {csrf}, "user_id": {"USER001"}, "pin": {"0000"}, "candidate": {"CAND01"},
	})
	if !strings.Contains(body, "Incorrect PIN") {
		t.Fatalf("wrong PIN did not produce %q: %s", "Incorrect PIN", truncate(body))
	}
}
