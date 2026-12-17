package crypto

import (
	"bytes"
	"errors"
	"testing"
)

var (
	testAAD  = []byte("ballot-id-1:ELEC-001")
	testSalt = []byte("ELEC-001")
)

func newTestKeyPair(t *testing.T) (privateKey, publicKey []byte) {
	t.Helper()
	priv, pub, err := GenerateElectionKeyPair()
	if err != nil {
		t.Fatalf("GenerateElectionKeyPair: %v", err)
	}
	if len(priv) != 32 || len(pub) != 32 {
		t.Fatalf("key lengths = %d/%d, want 32/32", len(priv), len(pub))
	}
	return priv, pub
}

func TestSealOpenRoundTrip(t *testing.T) {
	priv, pub := newTestKeyPair(t)

	plaintext := []byte(`{"election_id":"ELEC-001","candidate_id":"CAND01"}`)
	sealed, err := SealBallot(pub, plaintext, testAAD, testSalt)
	if err != nil {
		t.Fatalf("SealBallot: %v", err)
	}

	if len(sealed.EphemeralPub) != 32 {
		t.Fatalf("ephemeral public key length = %d, want 32", len(sealed.EphemeralPub))
	}
	if len(sealed.Nonce) != 12 {
		t.Fatalf("nonce length = %d, want 12", len(sealed.Nonce))
	}
	if len(sealed.Ciphertext) <= len(plaintext) {
		t.Fatalf("ciphertext length = %d, expected ciphertext + 16-byte tag", len(sealed.Ciphertext))
	}
	if bytes.Contains(sealed.Ciphertext, []byte("CAND01")) {
		t.Fatal("plaintext candidate ID is visible in the ciphertext")
	}

	got, err := OpenBallot(priv, sealed.EphemeralPub, sealed.Nonce, sealed.Ciphertext, testAAD, testSalt)
	if err != nil {
		t.Fatalf("OpenBallot: %v", err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatalf("round trip mismatch: got %q want %q", got, plaintext)
	}
}

func TestOpenWithWrongKeyFails(t *testing.T) {
	_, pub := newTestKeyPair(t)
	wrongPriv, _ := newTestKeyPair(t)

	sealed, err := SealBallot(pub, []byte("secret vote"), testAAD, testSalt)
	if err != nil {
		t.Fatalf("SealBallot: %v", err)
	}

	if _, err := OpenBallot(wrongPriv, sealed.EphemeralPub, sealed.Nonce, sealed.Ciphertext, testAAD, testSalt); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("got %v, want ErrDecrypt", err)
	}
}

func TestOpenWithWrongAADFails(t *testing.T) {
	priv, pub := newTestKeyPair(t)

	sealed, err := SealBallot(pub, []byte("secret vote"), testAAD, testSalt)
	if err != nil {
		t.Fatalf("SealBallot: %v", err)
	}

	wrongAAD := []byte("a-different-ballot-id:ELEC-001")
	if _, err := OpenBallot(priv, sealed.EphemeralPub, sealed.Nonce, sealed.Ciphertext, wrongAAD, testSalt); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("got %v, want ErrDecrypt", err)
	}
}

func TestOpenWithWrongSaltFails(t *testing.T) {
	priv, pub := newTestKeyPair(t)

	sealed, err := SealBallot(pub, []byte("secret vote"), testAAD, testSalt)
	if err != nil {
		t.Fatalf("SealBallot: %v", err)
	}

	if _, err := OpenBallot(priv, sealed.EphemeralPub, sealed.Nonce, sealed.Ciphertext, testAAD, []byte("ELEC-999")); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("got %v, want ErrDecrypt", err)
	}
}

func TestOpenWithTamperedCiphertextFails(t *testing.T) {
	priv, pub := newTestKeyPair(t)

	sealed, err := SealBallot(pub, []byte("secret vote"), testAAD, testSalt)
	if err != nil {
		t.Fatalf("SealBallot: %v", err)
	}

	sealed.Ciphertext[len(sealed.Ciphertext)-1] ^= 0xff
	if _, err := OpenBallot(priv, sealed.EphemeralPub, sealed.Nonce, sealed.Ciphertext, testAAD, testSalt); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("got %v, want ErrDecrypt", err)
	}
}

func TestOpenWithTamperedNonceFails(t *testing.T) {
	priv, pub := newTestKeyPair(t)

	sealed, err := SealBallot(pub, []byte("secret vote"), testAAD, testSalt)
	if err != nil {
		t.Fatalf("SealBallot: %v", err)
	}

	sealed.Nonce[0] ^= 0xff
	if _, err := OpenBallot(priv, sealed.EphemeralPub, sealed.Nonce, sealed.Ciphertext, testAAD, testSalt); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("got %v, want ErrDecrypt", err)
	}
}

func TestOpenWithTamperedEphemeralKeyFails(t *testing.T) {
	priv, pub := newTestKeyPair(t)

	sealed, err := SealBallot(pub, []byte("secret vote"), testAAD, testSalt)
	if err != nil {
		t.Fatalf("SealBallot: %v", err)
	}

	sealed.EphemeralPub[0] ^= 0xff
	if _, err := OpenBallot(priv, sealed.EphemeralPub, sealed.Nonce, sealed.Ciphertext, testAAD, testSalt); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("got %v, want ErrDecrypt", err)
	}
}

func TestOpenRejectsMalformedInput(t *testing.T) {
	priv, pub := newTestKeyPair(t)

	sealed, err := SealBallot(pub, []byte("secret vote"), testAAD, testSalt)
	if err != nil {
		t.Fatalf("SealBallot: %v", err)
	}

	if _, err := OpenBallot(priv[:8], sealed.EphemeralPub, sealed.Nonce, sealed.Ciphertext, testAAD, testSalt); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("short private key: got %v, want ErrDecrypt", err)
	}
	if _, err := OpenBallot(priv, sealed.EphemeralPub[:8], sealed.Nonce, sealed.Ciphertext, testAAD, testSalt); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("short ephemeral key: got %v, want ErrDecrypt", err)
	}
	if _, err := OpenBallot(priv, sealed.EphemeralPub, []byte{1, 2, 3}, sealed.Ciphertext, testAAD, testSalt); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("short nonce: got %v, want ErrDecrypt", err)
	}
}

// TestSealIsRandomized shows that encrypting the same vote twice produces
// unrelated ciphertexts (fresh ephemeral key + fresh nonce each time). This is
// what stops an observer from spotting "two people voted the same way" just by
// comparing ciphertexts.
func TestSealIsRandomized(t *testing.T) {
	_, pub := newTestKeyPair(t)
	plaintext := []byte("same vote")

	a, err := SealBallot(pub, plaintext, testAAD, testSalt)
	if err != nil {
		t.Fatalf("SealBallot a: %v", err)
	}
	b, err := SealBallot(pub, plaintext, testAAD, testSalt)
	if err != nil {
		t.Fatalf("SealBallot b: %v", err)
	}

	if bytes.Equal(a.Ciphertext, b.Ciphertext) {
		t.Fatal("two seals of the same plaintext produced identical ciphertext")
	}
	if bytes.Equal(a.EphemeralPub, b.EphemeralPub) {
		t.Fatal("two seals reused the ephemeral key")
	}
	if bytes.Equal(a.Nonce, b.Nonce) {
		t.Fatal("two seals reused the nonce")
	}
}
