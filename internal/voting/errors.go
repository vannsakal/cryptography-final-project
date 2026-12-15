package voting

import "errors"

// Domain errors returned by the Service. The CLI turns each of these into a
// [BLOCKED] line, which keeps the presentation consistent during a demo.
//
// Messages are capitalised because they are shown directly to the user
// (for example "[BLOCKED] Duplicate vote detected").
var (
	ErrNoElection     = errors.New("No election has been created yet")
	ErrElectionExists = errors.New("An election already exists")

	ErrElectionNotOpen   = errors.New("Election is not open yet")
	ErrElectionClosed    = errors.New("Election is closed")
	ErrElectionLocked    = errors.New("Candidates can no longer be changed")
	ErrNoCandidates      = errors.New("Election has no candidates")
	ErrInvalidState      = errors.New("Invalid election state")
	ErrNotClosedForTally = errors.New("Close the election before viewing results")

	ErrNotAdmin = errors.New("Administrator login required")

	ErrAdminExists        = errors.New("Administrator account already exists")
	ErrAdminNotConfigured = errors.New("No administrator account configured")
	ErrBadAdminPassword   = errors.New("Invalid administrator password")

	ErrUnknownVoter     = errors.New("Incorrect User ID")
	ErrBadPIN           = errors.New("Incorrect PIN")
	ErrDuplicateVote    = errors.New("Duplicate vote detected")
	ErrUnknownCandidate = errors.New("Unknown or invalid candidate")

	ErrKeysMissing = errors.New("Election encryption keys are missing")

	ErrBadSignature     = errors.New("Ballot signature verification failed")
	ErrReplay           = errors.New("Replay attack detected")
	ErrInvalidBallot    = errors.New("Invalid ballot rejected")
	ErrElectionMismatch = errors.New("Ballot does not belong to this election")

	ErrInvalidInput = errors.New("Invalid input")
)
