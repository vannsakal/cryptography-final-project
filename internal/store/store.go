// Package store is VOTARA's persistence layer.
//
// Everything is plain JSON in a local directory, as required for an
// understandable university prototype. This package knows nothing about
// elections or ballots: it only reads and writes JSON documents safely.
package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// ErrNotFound means "this data file does not exist yet" (for example on the
// very first run). Callers turn it into a friendly message instead of a crash.
var ErrNotFound = errors.New("data file not found")

// cleanReadError strips the *fs.PathError wrapper so an error that reaches a
// user-facing page or log cannot disclose the absolute filesystem path. The
// logical file name is added by the caller.
func cleanReadError(err error) error {
	var pathErr *fs.PathError
	if errors.As(err, &pathErr) {
		return pathErr.Err
	}
	return err
}

// filePerm is used for every data file. 0600 means only the owner can read
// or write it, which matters for voters.json, ballots.json and admin.json.
const filePerm os.FileMode = 0o600

// Store is a handle to a data directory.
type Store struct {
	dir string
}

// New creates the data directory (mode 0700) if needed and returns a Store.
func New(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create data directory %s: %w", dir, err)
	}
	return &Store{dir: dir}, nil
}

// Dir returns the data directory.
func (s *Store) Dir() string { return s.dir }

// Path returns the full path of a data file.
func (s *Store) Path(name string) string {
	return filepath.Join(s.dir, name)
}

// ReadFile returns the raw contents of a data file. It is used by the
// verification privacy check, which needs to inspect the exact JSON shape.
// Errors are sanitised so no absolute path leaks to a web page.
func (s *Store) ReadFile(name string) ([]byte, error) {
	data, err := os.ReadFile(s.Path(name))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("read %s: %w", name, cleanReadError(err))
	}
	return data, nil
}

// Load reads and JSON-decodes a file into v.
// It returns ErrNotFound when the file does not exist.
func (s *Store) Load(name string, v any) error {
	data, err := s.ReadFile(name)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(data, v); err != nil {
		return fmt.Errorf("parse %s: %w", name, err)
	}
	return nil
}

// Save JSON-encodes v and writes it atomically with 0600 permissions.
func (s *Store) Save(name string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return fmt.Errorf("encode %s: %w", name, err)
	}
	data = append(data, '\n')

	if err := writeFileAtomic(s.Path(name), data, filePerm); err != nil {
		return fmt.Errorf("save %s: %w", name, err)
	}
	return nil
}
