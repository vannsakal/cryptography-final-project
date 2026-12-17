package crypto

import (
	"testing"

	"votara/internal/model"
)

func TestHashPasswordVerify(t *testing.T) {
	hash, err := HashPassword("correct horse battery staple")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}

	ok, err := VerifyPassword(hash, "correct horse battery staple")
	if err != nil {
		t.Fatalf("VerifyPassword: %v", err)
	}
	if !ok {
		t.Fatal("correct password was rejected")
	}

	wrong, err := VerifyPassword(hash, "wrong password")
	if err != nil {
		t.Fatalf("VerifyPassword wrong: %v", err)
	}
	if wrong {
		t.Fatal("wrong password was accepted")
	}
}

func TestHashPasswordUsesFreshSalt(t *testing.T) {
	a, err := HashPassword("same-password")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	b, err := HashPassword("same-password")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	if a.Salt == b.Salt {
		t.Fatal("two hashes of the same password used the same salt")
	}
	if a.Hash == b.Hash {
		t.Fatal("two hashes of the same password are identical")
	}
}

func TestVerifyPasswordRejectsTamperedRecord(t *testing.T) {
	hash, err := HashPassword("secret")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}

	cases := []struct {
		name string
		mod  func(*model.PasswordHash)
	}{
		{"unknown algorithm", func(h *model.PasswordHash) { h.Algorithm = "rot13" }},
		{"absurd memory", func(h *model.PasswordHash) { h.MemoryKiB = 1 << 30 }},
		{"bad salt", func(h *model.PasswordHash) { h.Salt = "!!!" }},
		{"empty hash", func(h *model.PasswordHash) { h.Hash = "" }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := hash
			tc.mod(&h)
			if _, err := VerifyPassword(h, "secret"); err == nil {
				t.Fatal("expected an error for a tampered hash record")
			}
		})
	}
}
