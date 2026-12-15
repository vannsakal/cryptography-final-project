// Package ui prints VOTARA's terminal output.
//
// Keeping the output tags in one place means the demo looks the same
// everywhere: [PASS] for success, [BLOCKED] for a refused action, [ALERT]
// for a security problem, and indented text for detail.
package ui

import (
	"bufio"
	"fmt"
	"io"
	"strings"
)

// UI reads lines from in and writes to out. Passing in/out explicitly keeps
// it testable and avoids a hidden dependency on os.Stdin/os.Stdout.
type UI struct {
	in  *bufio.Reader
	out io.Writer
}

// New returns a UI.
func New(in io.Reader, out io.Writer) *UI {
	return &UI{in: bufio.NewReader(in), out: out}
}

// Prompt prints label and reads one line, trimming surrounding whitespace.
// It returns io.EOF when input ends, which the CLI treats as "exit".
func (u *UI) Prompt(label string) (string, error) {
	fmt.Fprint(u.out, label)
	line, err := u.in.ReadString('\n')
	if err != nil && line == "" {
		return "", err
	}
	return strings.TrimSpace(line), nil
}

// Pass reports a successful, expected action.
func (u *UI) Pass(msg string) { fmt.Fprintf(u.out, "[PASS] %s\n", msg) }

// Blocked reports an action that was correctly refused.
func (u *UI) Blocked(msg string) { fmt.Fprintf(u.out, "[BLOCKED] %s\n", msg) }

// Alert reports a security or consistency problem.
func (u *UI) Alert(msg string) { fmt.Fprintf(u.out, "[ALERT] %s\n", msg) }

// Fail reports a failed verification check.
func (u *UI) Fail(msg string) { fmt.Fprintf(u.out, "[FAIL] %s\n", msg) }

// Info prints an indented detail line.
func (u *UI) Info(msg string) { fmt.Fprintf(u.out, "       %s\n", msg) }

// Note prints an informational line with an explicit [INFO] tag.
func (u *UI) Note(msg string) { fmt.Fprintf(u.out, "[INFO] %s\n", msg) }

// Line prints a blank line.
func (u *UI) Line() { fmt.Fprintln(u.out) }

// Raw prints a line without any tag.
func (u *UI) Raw(format string, args ...any) {
	fmt.Fprintf(u.out, format+"\n", args...)
}
