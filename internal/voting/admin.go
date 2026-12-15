package voting

import (
	"errors"
	"fmt"

	"votara/internal/crypto"
	"votara/internal/model"
	"votara/internal/store"
)

// minAdminPasswordLen is a deliberately modest minimum for a prototype.
// Real systems should enforce length and screen against breached passwords.
const minAdminPasswordLen = 8

// AdminConfigured reports whether an administrator account exists.
func (s *Service) AdminConfigured() (bool, error) {
	var h model.PasswordHash
	err := s.st.Load(fileAdmin, &h)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return h.Hash != "", nil
}

// SetupAdmin creates the administrator account. It is only allowed once.
func (s *Service) SetupAdmin(password string) error {
	configured, err := s.AdminConfigured()
	if err != nil {
		return err
	}
	if configured {
		return ErrAdminExists
	}
	if len(password) < minAdminPasswordLen {
		return fmt.Errorf("%w: administrator password must be at least %d characters",
			ErrInvalidInput, minAdminPasswordLen)
	}
	if len(password) > maxAdminPassLen {
		return fmt.Errorf("%w: administrator password must be at most %d characters",
			ErrInvalidInput, maxAdminPassLen)
	}

	hash, err := crypto.HashPassword(password)
	if err != nil {
		return err
	}
	if err := s.st.Save(fileAdmin, hash); err != nil {
		return err
	}
	return nil
}

// Login verifies the administrator password and starts an in-memory session.
// The session lasts until Logout or until the process exits.
func (s *Service) Login(password string) error {
	if len(password) == 0 || len(password) > maxAdminPassLen {
		// Do not run Argon2 on an absurdly large candidate password.
		return ErrBadAdminPassword
	}

	var hash model.PasswordHash
	if err := s.st.Load(fileAdmin, &hash); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return ErrAdminNotConfigured
		}
		return err
	}

	ok, err := crypto.VerifyPassword(hash, password)
	if err != nil {
		return err
	}
	if !ok {
		return ErrBadAdminPassword
	}

	s.loggedIn = true
	return nil
}

// Logout ends the administrator session.
func (s *Service) Logout() { s.loggedIn = false }

// requireAdmin guards every administrative operation.
//
// This is authentication only: it decides whether the caller may perform
// admin actions. It has nothing to do with which candidate anyone chose.
func (s *Service) requireAdmin() error {
	if !s.loggedIn {
		return ErrNotAdmin
	}
	return nil
}
