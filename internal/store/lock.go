package store

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Lock is a simple single-instance guard.
//
// VOTARA is a single-process CLI and does not implement multi-process
// transactions. The lock file stops two copies from writing the same JSON
// files at the same time, which would otherwise corrupt state.
type Lock struct {
	path string
}

// AcquireLock creates data/.lock exclusively (O_CREATE|O_EXCL).
// If the file already exists we refuse to start rather than risk two
// processes interleaving writes. A lock left behind by a process that is no
// longer running is reclaimed once.
func (s *Store) AcquireLock() (*Lock, error) {
	path := s.Path(".lock")

	for attempt := 0; ; attempt++ {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err == nil {
			return finishLock(f, path)
		}
		if !errors.Is(err, fs.ErrExist) {
			return nil, fmt.Errorf("create lock file: %w", err)
		}
		if attempt == 0 && reclaimStaleLock(path) {
			continue
		}
		return nil, fmt.Errorf(
			"lock file %s already exists: another VOTARA instance may be running "+
				"(delete it only if you are sure no other instance is active)", path)
	}
}

// finishLock records this process's PID and closes the lock file.
func finishLock(f *os.File, path string) (*Lock, error) {
	if _, err := fmt.Fprintf(f, "%d\n", os.Getpid()); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return nil, fmt.Errorf("write lock file: %w", err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(path)
		return nil, fmt.Errorf("close lock file: %w", err)
	}
	return &Lock{path: path}, nil
}

// reclaimStaleLock removes path when it records a PID that is no longer
// running. It returns true only when this call removed the file.
//
// A PID can be reused by an unrelated process after the lock owner dies.
// That is treated as a live lock: refusing to start is safer than risking
// two writers on the same JSON files.
func reclaimStaleLock(path string) bool {
	pid, ok := readLockPID(path)
	if !ok {
		// The owner may be between O_EXCL create and writing its PID.
		time.Sleep(50 * time.Millisecond)
		pid, ok = readLockPID(path)
		if !ok {
			return removeLockFile(path)
		}
	}
	if pid == os.Getpid() {
		return false
	}

	err := syscall.Kill(pid, 0)
	switch {
	case err == nil, errors.Is(err, syscall.EPERM):
		return false
	case errors.Is(err, syscall.ESRCH):
		return removeLockFile(path)
	default:
		return false
	}
}

// readLockPID parses the PID stored in a lock file.
func readLockPID(path string) (int, bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, false
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || pid <= 0 {
		return 0, false
	}
	return pid, true
}

// removeLockFile reports whether path no longer exists after the call.
func removeLockFile(path string) bool {
	err := os.Remove(path)
	return err == nil || errors.Is(err, fs.ErrNotExist)
}

// Release removes the lock file. It is safe to call on a nil Lock.
func (l *Lock) Release() error {
	if l == nil {
		return nil
	}
	if err := os.Remove(l.path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("remove lock file: %w", err)
	}
	return nil
}
