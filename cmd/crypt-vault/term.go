package main

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/term"

	"github.com/dorkone/crypt-vault/vault"
)

var stdin = bufio.NewReader(os.Stdin)

func stdinIsTerminal() bool  { return term.IsTerminal(int(os.Stdin.Fd())) }
func stderrIsTerminal() bool { return term.IsTerminal(int(os.Stderr.Fd())) }

// errorf writes a line to standard error, stderrf writes without adding a
// newline (prompts, progress), and outf writes to standard output. A failed
// write to the terminal or a closed pipe can't be reported anywhere useful,
// so it is ignored; commands that print data (ls, cat) check their writes.
func errorf(format string, a ...any)  { _, _ = fmt.Fprintf(os.Stderr, format+"\n", a...) }
func stderrf(format string, a ...any) { _, _ = fmt.Fprintf(os.Stderr, format, a...) }
func outf(format string, a ...any)    { _, _ = fmt.Fprintf(os.Stdout, format, a...) }

// readSecret prompts without echo. When stdin is not a terminal it reads one
// line from stdin, so scripts can pipe a passphrase in.
func readSecret(prompt string) ([]byte, error) {
	fd := int(os.Stdin.Fd())
	if term.IsTerminal(fd) {
		stderrf("%s", prompt)
		b, err := term.ReadPassword(fd)
		stderrf("\n")
		return b, err
	}
	line, err := stdin.ReadBytes('\n')
	if err != nil && len(line) == 0 {
		return nil, errors.New("no passphrase provided on standard input")
	}
	return bytes.TrimRight(line, "\r\n"), nil
}

// readNewSecret asks for a new passphrase twice and warns about short ones.
func readNewSecret(what string) ([]byte, error) {
	for {
		a, err := readSecret(fmt.Sprintf("New %s: ", what))
		if err != nil {
			return nil, err
		}
		if len(a) == 0 {
			return nil, fmt.Errorf("empty %s", what)
		}
		if !stdinIsTerminal() {
			return a, nil
		}
		b, err := readSecret(fmt.Sprintf("Repeat %s: ", what))
		if err != nil {
			return nil, err
		}
		if !bytes.Equal(a, b) {
			errorf("They don't match, try again.")
			continue
		}
		if n := utf8.RuneCount(a); n < 12 {
			errorf("Warning: %d characters is short. A strong passphrase is 4+ random words or 14+ random characters.", n)
			if !confirm("Use it anyway?") {
				continue
			}
		}
		return a, nil
	}
}

func readLine(prompt string) (string, error) {
	stderrf("%s", prompt)
	line, err := stdin.ReadString('\n')
	if err != nil && line == "" {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}

func confirm(q string) bool {
	if !stdinIsTerminal() {
		return false
	}
	a, err := readLine(q + " [y/N] ")
	return err == nil && (strings.EqualFold(a, "y") || strings.EqualFold(a, "yes"))
}

// progressBar renders a single updating status line on stderr.
type progressBar struct {
	label string
	last  time.Time
	shown bool
	start time.Time
}

func newProgress(label string) *progressBar {
	return &progressBar{label: label, start: time.Now()}
}

func (p *progressBar) update(done, total int64, name string) {
	if !stderrIsTerminal() || time.Since(p.last) < 100*time.Millisecond {
		return
	}
	p.last = time.Now()
	pct := 100.0
	if total > 0 {
		pct = float64(done) * 100 / float64(total)
	}
	line := fmt.Sprintf("%s %5.1f%%  %s / %s  %s", p.label, pct, vault.FormatBytes(done), vault.FormatBytes(total), name)
	if w, _, err := term.GetSize(int(os.Stderr.Fd())); err == nil && w > 10 && utf8.RuneCountInString(line) >= w {
		r := []rune(line)
		line = string(r[:w-2]) + "…"
	}
	stderrf("\r\033[K%s", line)
	p.shown = true
}

func (p *progressBar) done() {
	if p.shown {
		stderrf("\r\033[K")
	}
}
