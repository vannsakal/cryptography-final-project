package demo_test

import (
	"bytes"
	"strings"
	"testing"

	"votara/internal/demo"
	"votara/internal/store"
	"votara/internal/ui"
	"votara/internal/voting"
)

// TestPresentationFlow runs the guided demo against an empty temporary
// election and checks the narrative reaches the expected end state. Pauses
// are skipped because the input reader is empty.
func TestPresentationFlow(t *testing.T) {
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatalf("store.New: %v", err)
	}

	var out bytes.Buffer
	d := demo.New(voting.New(st), ui.New(strings.NewReader(""), &out))

	if err := d.Presentation(); err != nil {
		t.Fatalf("Presentation: %v", err)
	}

	text := out.String()
	want := []string{
		"STEP 1 - ADMINISTRATOR SETUP",
		"STEP 3 - SUCCESSFUL VOTING",
		"Duplicate vote detected.",
		"Voter identity is separated from the stored ballot",
		"Replay attack detected.",
		"Invalid ballot rejected.",
		"Ballot integrity check failed",
		"Audit chain integrity failed",
		"FINAL RESULT: ELECTION VERIFICATION PASSED",
		"VOTARA SECURITY SUMMARY",
	}
	for _, fragment := range want {
		if !strings.Contains(text, fragment) {
			t.Fatalf("presentation output is missing %q", fragment)
		}
	}

	// The presentation must never print key material.
	for _, secret := range []string{"private_key", "BEGIN PRIVATE", "signing_private"} {
		if strings.Contains(text, secret) {
			t.Fatalf("presentation output leaked %q", secret)
		}
	}
}
