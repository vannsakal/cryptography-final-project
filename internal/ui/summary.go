package ui

// PrintSecuritySummary prints the one-screen summary used at the end of a
// presentation. These are capabilities of the prototype, not a claim that
// the system is secure for real elections.
func PrintSecuritySummary(u *UI) {
	u.Raw("")
	u.Raw("VOTARA SECURITY SUMMARY")
	u.Raw("-----------------------")
	for _, line := range []string{
		"One voter = one vote",
		"Ballots encrypted",
		"Voter identity separated from ballot",
		"Ballot integrity protected",
		"Replay attacks blocked",
		"Audit log tamper detection",
		"Election verification",
		"Candidate totals verified",
	} {
		u.Pass(line)
	}
	u.Raw("")
	u.Note("VOTARA is an educational privacy-preserving prototype.")
	u.Note("It is not production election software, not perfectly secure, and not \"unhackable\".")
	u.Note("It does not provide real-world anonymity guarantees.")
}
