package store

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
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
// processes interleaving writes.
func (s *Store) AcquireLock() (*Lock, error) {
	path := s.Path(".lock")

	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		if errors.Is(err, fs.ErrExist) {
			return nil, fmt.Errorf(
				"lock file %s already exists: another VOTARA instance may be running "+
					"(delete it only if you are sure no other instance is active)", path)
		}
		return nil, fmt.Errorf("create lock file: %w", err)
	}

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
