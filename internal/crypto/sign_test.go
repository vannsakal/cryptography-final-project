package crypto

import (
	"bytes"
	"testing"
)

func TestSignVerifyRoundTrip(t *testing.T) {
	priv, pub, err := GenerateSigningKeyPair()
	if err != nil {
		t.Fatalf("GenerateSigningKeyPair: %v", err)
	}
	message := []byte("votara-ballot-record-v1\nballot_id=abc\n")

	sig, err := SignMessage(priv, message)
	if err != nil {
		t.Fatalf("SignMessage: %v", err)
	}
	if len(sig) != 64 {
		t.Fatalf("signature is %d bytes, want 64", len(sig))
	}
	if !VerifyMessage(pub, message, sig) {
		t.Fatal("valid signature was rejected")
	}
}

func TestVerifyRejectsModifiedMessage(t *testing.T) {
	priv, pub, err := GenerateSigningKeyPair()
	if err != nil {
		t.Fatalf("GenerateSigningKeyPair: %v", err)
	}
	sig, err := SignMessage(priv, []byte("original record"))
	if err != nil {
		t.Fatalf("SignMessage: %v", err)
	}

	if VerifyMessage(pub, []byte("modified record"), sig) {
		t.Fatal("signature verified for a modified message")
	}
}

func TestVerifyRejectsWrongKey(t *testing.T) {
	priv, _, err := GenerateSigningKeyPair()
	if err != nil {
		t.Fatalf("GenerateSigningKeyPair: %v", err)
	}
	_, otherPub, err := GenerateSigningKeyPair()
	if err != nil {
		t.Fatalf("GenerateSigningKeyPair: %v", err)
	}

	message := []byte("record")
	sig, err := SignMessage(priv, message)
	if err != nil {
		t.Fatalf("SignMessage: %v", err)
	}

	if VerifyMessage(otherPub, message, sig) {
		t.Fatal("signature verified under the wrong public key")
	}
}

func TestVerifyRejectsMalformedInput(t *testing.T) {
	priv, pub, err := GenerateSigningKeyPair()
	if err != nil {
		t.Fatalf("GenerateSigningKeyPair: %v", err)
	}
	message := []byte("record")
	sig, err := SignMessage(priv, message)
	if err != nil {
		t.Fatalf("SignMessage: %v", err)
	}

	if VerifyMessage(pub[:16], message, sig) {
		t.Fatal("short public key was accepted")
	}
	if VerifyMessage(pub, message, sig[:32]) {
		t.Fatal("short signature was accepted")
	}
	if VerifyMessage(pub, message, bytes.Repeat([]byte{0}, 64)) {
		t.Fatal("zero signature was accepted")
	}
	if _, err := SignMessage(priv[:16], message); err == nil {
		t.Fatal("short private key was accepted")
	}
}
