package voting

import (
	"votara/internal/model"
)

// Tally counts the ballots of a CLOSED election.
//
// PHASE 3: each ballot is decrypted with the election private key, the
// candidate ID inside is validated against the frozen candidate snapshot, and
// only then is it counted. A ballot that fails authentication (modified
// ciphertext, wrong nonce, wrong AAD, wrong key, malformed payload) is
// excluded and counted as invalid instead of being silently ignored.
//
// Privacy is unchanged: the tally reports aggregate counts only. It never
// reports a voter, and ballots contain no voter identity to report.
func (s *Service) Tally() (model.TallyResult, error) {
	el, err := s.loadElection()
	if err != nil {
		return model.TallyResult{}, err
	}
	if el.Status != model.StatusClosed {
		return model.TallyResult{}, ErrNotClosedForTally
	}

	ballots, err := s.loadBallots()
	if err != nil {
		return model.TallyResult{}, err
	}

	keys, err := s.loadKeys()
	if err != nil {
		return model.TallyResult{}, err
	}

	counts := make(map[string]int, len(el.Candidates))
	for _, c := range el.Candidates {
		counts[c.ID] = 0 // show every candidate, including zero-vote ones
	}

	accepted, invalid := 0, 0
	for _, b := range ballots.Ballots {
		if b.ElectionID != el.ID {
			invalid++
			continue
		}

		// Phase 4: a stored record must carry a valid Ed25519 signature
		// before its ciphertext is trusted at all.
		if err := s.verifyBallotSignature(keys, b); err != nil {
			invalid++
			continue
		}

		inner, err := s.openBallot(keys, b)
		if err != nil {
			// Authentication failure or malformed payload. Do not reveal
			// which: the detailed error is deliberately not propagated.
			invalid++
			continue
		}

		if _, ok := counts[inner.CandidateID]; !ok {
			invalid++
			continue
		}

		counts[inner.CandidateID]++
		accepted++
	}

	return model.TallyResult{
		ElectionID: el.ID,
		Counts:     counts,
		Accepted:   accepted,
		Invalid:    invalid,
	}, nil
}
