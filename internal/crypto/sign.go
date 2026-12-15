// Ed25519 signing helpers (Phase 4).
//
// AES-GCM and Ed25519 protect different things in VOTARA:
//
//   - AES-256-GCM seals the ballot payload: confidentiality + authentication
//     of the ciphertext, its nonce and its AAD.
//   - Ed25519 signs the stored ballot record: authenticity and integrity of
//     the whole row, including public fields that AES-GCM does not cover
//     (ballot_id, election_id, cast_at) and including the ciphertext itself.
//
// Signatures do not hide anything. They prove that a record was produced by
// the holder of the election signing key and has not been changed since.
package crypto

import (
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
)

// GenerateSigningKeyPair creates a fresh Ed25519 key pair.
func GenerateSigningKeyPair() (privateKey, publicKey []byte, err error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generate Ed25519 key: %w", err)
	}
	return priv, pub, nil
}

// SignMessage returns the Ed25519 signature of message.
func SignMessage(privateKey, message []byte) ([]byte, error) {
	if len(privateKey) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("invalid Ed25519 private key length %d", len(privateKey))
	}
	return ed25519.Sign(ed25519.PrivateKey(privateKey), message), nil
}

// VerifyMessage reports whether signature is a valid signature of message
// under publicKey. It returns false (rather than panicking) for malformed
// inputs, which matters because signatures arrive from stored data.
func VerifyMessage(publicKey, message, signature []byte) bool {
	if len(publicKey) != ed25519.PublicKeySize || len(signature) != ed25519.SignatureSize {
		return false
	}
	return ed25519.Verify(ed25519.PublicKey(publicKey), message, signature)
}
