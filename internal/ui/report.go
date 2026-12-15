package ui

import "votara/internal/model"

// PrintVerification renders a complete election verification report.
func PrintVerification(u *UI, report model.VerificationReport) {
	u.Raw("")
	u.Raw("ELECTION VERIFICATION")
	u.Raw("---------------------")
	for _, c := range report.Checks {
		if c.OK {
			u.Pass(c.Name)
		} else {
			u.Fail(c.Name)
			if c.Detail != "" {
				u.Info(c.Detail)
			}
		}
	}
	u.Raw("")
	if report.Passed {
		u.Raw("FINAL RESULT: ELECTION VERIFICATION PASSED")
	} else {
		u.Raw("FINAL RESULT: ELECTION VERIFICATION FAILED")
	}
}

// PrintVerificationFailures prints only the failing sections. It is used by
// the tampering demonstrations to keep the output focused on the attack.
func PrintVerificationFailures(u *UI, report model.VerificationReport) {
	for _, c := range report.Checks {
		if c.OK {
			continue
		}
		u.Fail(c.Name)
		if c.Detail != "" {
			u.Info(c.Detail)
		}
	}
}
