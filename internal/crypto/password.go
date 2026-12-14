// Package crypto contains VOTARA's cryptographic helpers.
//
// PHASE 2 SCOPE: only password/PIN hashing lives here. Ballot encryption,
// integrity hashing and signing arrive in Phase 3 and Phase 4.
package crypto

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"

	"golang.org/x/crypto/argon2"

	"votara/internal/model"
)

// Argon2id parameters. Memory-hard hashing makes offline guessing of a
// stolen password hash expensive. These values are reasonable for a desktop
// prototype; a real deployment would tune and justify them explicitly.
const (
	argonMemoryKiB = 64 * 1024 // 64 MiB
	argonTime      = 2         // iterations
	argonThreads   = 2         // parallelism
	argonKeyLen    = 32        // 256-bit derived key
	argonSaltLen   = 16        // 128-bit random salt
)

// HashPassword derives an Argon2id hash from a secret (admin password or
// voter PIN). A fresh random salt is generated for every call, so two users
// with the same password get different hashes.
func HashPassword(secret string) (model.PasswordHash, error) {
	salt := make([]byte, argonSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return model.PasswordHash{}, fmt.Errorf("generate salt: %w", err)
	}

	key := argon2.IDKey(
		[]byte(secret),
		salt,
		argonTime,
		argonMemoryKiB,
		argonThreads,
		argonKeyLen,
	)

	return model.PasswordHash{
		Algorithm: "argon2id",
		MemoryKiB: argonMemoryKiB,
		Time:      argonTime,
		Threads:   argonThreads,
		Salt:      base64.StdEncoding.EncodeToString(salt),
		Hash:      base64.StdEncoding.EncodeToString(key),
	}, nil
}

// VerifyPassword recomputes the hash with the stored salt and parameters and
// compares it in constant time (subtle.ConstantTimeCompare), so the check
// does not leak how many bytes matched.
func VerifyPassword(stored model.PasswordHash, secret string) (bool, error) {
	if stored.Algorithm != "argon2id" {
		return false, fmt.Errorf("unsupported password hash algorithm %q", stored.Algorithm)
	}
	// Refuse absurd parameters coming from a tampered file; this avoids a
	// "memory bomb" where a modified hash record forces a huge allocation.
	if stored.MemoryKiB > 1<<20 || stored.Time > 10 || stored.Threads > 16 {
		return false, errors.New("password hash parameters are out of range")
	}

	salt, err := base64.StdEncoding.DecodeString(stored.Salt)
	if err != nil {
		return false, fmt.Errorf("decode salt: %w", err)
	}
	want, err := base64.StdEncoding.DecodeString(stored.Hash)
	if err != nil {
		return false, fmt.Errorf("decode hash: %w", err)
	}
	if len(salt) == 0 || len(want) == 0 {
		return false, errors.New("password hash record is incomplete")
	}

	got := argon2.IDKey(
		[]byte(secret),
		salt,
		stored.Time,
		stored.MemoryKiB,
		stored.Threads,
		uint32(len(want)),
	)

	return subtle.ConstantTimeCompare(got, want) == 1, nil
}
