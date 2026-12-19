package web

import (
	"errors"
	"strings"

	"votara/internal/voting"
)

// Flash kinds. Each value maps to a CSS class: flash-pass, flash-info,
// flash-blocked or flash-error.
const (
	flashPass    = "pass"
	flashInfo    = "info"
	flashBlocked = "blocked"
	flashError   = "error"
)

// flashKindFor classifies a service error for presentation.
//
// Security refusals keep the project's amber [BLOCKED] semantics: they are the
// mechanisms being demonstrated, not bad form input. Invalid input, credential
// failures and unexpected errors are red.
func flashKindFor(err error) string {
	switch {
	case err == nil:
		return flashInfo
	case errors.Is(err, voting.ErrDuplicateVote),
		errors.Is(err, voting.ErrReplay),
		errors.Is(err, voting.ErrInvalidBallot),
		errors.Is(err, voting.ErrBadSignature),
		errors.Is(err, voting.ErrElectionMismatch):
		return flashBlocked
	case errors.Is(err, voting.ErrNoElection),
		errors.Is(err, voting.ErrElectionExists),
		errors.Is(err, voting.ErrElectionNotOpen),
		errors.Is(err, voting.ErrElectionClosed),
		errors.Is(err, voting.ErrElectionLocked),
		errors.Is(err, voting.ErrInvalidState),
		errors.Is(err, voting.ErrNotClosedForTally):
		return flashBlocked
	default:
		// Invalid input, bad credentials, unknown voters/candidates, missing
		// candidates and internal failures.
		return flashError
	}
}

// errorFieldFor names the form field responsible for an error, when it can be
// attributed to one. An empty string means "no single field".
func errorFieldFor(err error) string {
	switch {
	case errors.Is(err, voting.ErrBadPIN):
		return "pin"
	case errors.Is(err, voting.ErrUnknownVoter):
		return "user_id"
	case errors.Is(err, voting.ErrUnknownCandidate):
		return "candidate"
	case errors.Is(err, voting.ErrBadAdminPassword):
		return "password"
	default:
		return ""
	}
}

// displayMessage removes the generic "Invalid input: " prefix from validation
// errors and capitalises the remaining sentence for direct display.
func displayMessage(err error) string {
	if err == nil {
		return ""
	}
	msg := err.Error()
	if errors.Is(err, voting.ErrInvalidInput) {
		msg = strings.TrimPrefix(msg, voting.ErrInvalidInput.Error()+": ")
		if msg == "" {
			msg = voting.ErrInvalidInput.Error()
		}
		msg = strings.ToUpper(msg[:1]) + msg[1:]
	}
	return msg
}
