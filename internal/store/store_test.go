package store

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

type sample struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

func newTestStore(t *testing.T) *Store {
	t.Helper()
	st, err := New(t.TempDir())
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return st
}

func TestSaveLoadRoundTrip(t *testing.T) {
	st := newTestStore(t)

	in := sample{Name: "voters", Count: 3}
	if err := st.Save("test.json", in); err != nil {
		t.Fatalf("Save: %v", err)
	}

	var out sample
	if err := st.Load("test.json", &out); err != nil {
		t.Fatalf("Load: %v", err)
	}
	if out != in {
		t.Fatalf("round trip mismatch: got %+v want %+v", out, in)
	}
}

func TestLoadMissingReturnsErrNotFound(t *testing.T) {
	st := newTestStore(t)

	var out sample
	err := st.Load("missing.json", &out)
	if err != ErrNotFound {
		t.Fatalf("got %v, want ErrNotFound", err)
	}
}

func TestSaveUsesOwnerOnlyPermissions(t *testing.T) {
	st := newTestStore(t)
	if err := st.Save("secret.json", sample{Name: "x", Count: 1}); err != nil {
		t.Fatalf("Save: %v", err)
	}

	info, err := os.Stat(st.Path("secret.json"))
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("permissions = %04o, want 0600", perm)
	}
}

func TestAtomicWriteLeavesNoTempFiles(t *testing.T) {
	st := newTestStore(t)
	for i := 0; i < 3; i++ {
		if err := st.Save("data.json", sample{Name: "x", Count: i}); err != nil {
			t.Fatalf("Save: %v", err)
		}
	}

	entries, err := os.ReadDir(st.Dir())
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".tmp-") {
			t.Fatalf("temporary file left behind: %s", e.Name())
		}
	}
}

func TestSaveOverwriteKeepsCompleteContent(t *testing.T) {
	st := newTestStore(t)

	// Write a large value, then a small one. If the write were not atomic the
	// old bytes could linger past the new end and break JSON parsing.
	if err := st.Save("data.json", sample{Name: strings.Repeat("a", 4096), Count: 1}); err != nil {
		t.Fatalf("Save large: %v", err)
	}
	if err := st.Save("data.json", sample{Name: "small", Count: 2}); err != nil {
		t.Fatalf("Save small: %v", err)
	}

	var out sample
	if err := st.Load("data.json", &out); err != nil {
		t.Fatalf("Load: %v", err)
	}
	if out.Name != "small" || out.Count != 2 {
		t.Fatalf("unexpected content: %+v", out)
	}
}

func TestLockPreventsSecondInstance(t *testing.T) {
	dir := t.TempDir()

	st1, err := New(dir)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	lock, err := st1.AcquireLock()
	if err != nil {
		t.Fatalf("first AcquireLock: %v", err)
	}

	st2, err := New(dir)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if _, err := st2.AcquireLock(); err == nil {
		t.Fatal("second AcquireLock succeeded, want failure")
	}

	if err := lock.Release(); err != nil {
		t.Fatalf("Release: %v", err)
	}
	lock2, err := st2.AcquireLock()
	if err != nil {
		t.Fatalf("AcquireLock after release: %v", err)
	}
	if err := lock2.Release(); err != nil {
		t.Fatalf("Release: %v", err)
	}

	if _, err := os.Stat(filepath.Join(dir, ".lock")); !os.IsNotExist(err) {
		t.Fatalf("lock file still present: %v", err)
	}
}

func TestLockReclaimsStalePID(t *testing.T) {
	dir := t.TempDir()
	st, err := New(dir)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// Above Linux's default pid_max, so no live process can own it.
	if err := os.WriteFile(filepath.Join(dir, ".lock"), []byte("1073741824\n"), 0o600); err != nil {
		t.Fatalf("write stale lock: %v", err)
	}

	lock, err := st.AcquireLock()
	if err != nil {
		t.Fatalf("AcquireLock with stale lock: %v", err)
	}
	if err := lock.Release(); err != nil {
		t.Fatalf("Release: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, ".lock")); !os.IsNotExist(err) {
		t.Fatalf("lock file still present: %v", err)
	}
}

func TestLockRefusesLivePID(t *testing.T) {
	dir := t.TempDir()
	st, err := New(dir)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	lockPath := filepath.Join(dir, ".lock")
	if err := os.WriteFile(lockPath, []byte(strconv.Itoa(os.Getpid())+"\n"), 0o600); err != nil {
		t.Fatalf("write live lock: %v", err)
	}

	if _, err := st.AcquireLock(); err == nil {
		t.Fatal("AcquireLock succeeded with a live PID in the lock file")
	}
	if _, err := os.Stat(lockPath); err != nil {
		t.Fatalf("live lock file was removed: %v", err)
	}
}

func TestLockReclaimsEmptyFile(t *testing.T) {
	dir := t.TempDir()
	st, err := New(dir)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".lock"), nil, 0o600); err != nil {
		t.Fatalf("write empty lock: %v", err)
	}

	lock, err := st.AcquireLock()
	if err != nil {
		t.Fatalf("AcquireLock with empty lock: %v", err)
	}
	if err := lock.Release(); err != nil {
		t.Fatalf("Release: %v", err)
	}
}
