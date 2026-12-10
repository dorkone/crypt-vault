package main

import (
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/dorkone/crypt-vault/vault"
)

var cmdShell = &command{
	name: "shell", aliases: []string{"open"},
	summary: "open a vault in an interactive session",
	usage: `crypt-vault shell [unlock options] <vault>
crypt-vault <vault>

Unlocks once, then lets you browse, add, remove and extract. Drag files or
folders from your file manager into the terminal to add them.
` + unlockHelp,
	run: runShell,
}

const shellHelp = `Commands (paths inside the vault are relative to the current folder):
  ls [-l] [folder]               list a folder
  cd <folder>, pwd               change / show current vault folder (cd .. goes up)
  add [--overwrite] <paths>      encrypt files/folders from disk into this folder
                                 (tip: drag them into this window)
  rm [-y] <paths or patterns>    remove from the vault
  x [-o DIR] [--overwrite|--skip] [paths]
                                 decrypt (default: everything here) to DIR
                                 (default: the folder you started crypt-vault in)
  cat <file>                     print a file
  verify                         check every file for damage
  info                           show how the vault is locked
  help, exit`

type shell struct {
	v   *vault.Vault
	cwd string // vault folder, "" = root
}

func runShell(args []string) error {
	fs := newFlagSet("shell")
	var u unlockFlags
	u.register(fs)
	pos, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errUsage
	}
	v, err := u.open(pos[0])
	if err != nil {
		return err
	}
	defer v.Close()
	files, size := v.DirStats("")
	errorf("Opened %s: %d file(s), %s. Type 'help' for commands.", pos[0], files, vault.FormatBytes(size))
	sh := &shell{v: v}
	for {
		line, err := readLine("crypt-vault:/" + sh.cwd + "> ")
		if err != nil {
			if err == io.EOF {
				stderrf("\n")
				return nil
			}
			return err
		}
		words, err := splitArgs(line)
		if err != nil {
			errorf("%v", err)
			continue
		}
		if len(words) == 0 {
			continue
		}
		if words[0] == "exit" || words[0] == "quit" || words[0] == "q" {
			return nil
		}
		if err := sh.run(words); err != nil {
			errorf("error: %v", err)
		}
	}
}

// resolve turns a path typed in the shell into a vault path.
func (s *shell) resolve(p string) (string, error) {
	p = strings.ReplaceAll(p, "\\", "/")
	if !strings.HasPrefix(p, "/") {
		p = path.Join("/", s.cwd, p)
	}
	return vault.CleanVaultPath(p)
}

func (s *shell) resolveAll(ps []string) ([]string, error) {
	var out []string
	for _, p := range ps {
		r, err := s.resolve(p)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return s.v.Match(out)
}

func (s *shell) run(w []string) error {
	cmd, args := w[0], w[1:]
	switch cmd {
	case "help", "?":
		stderrf("%s\n", shellHelp)
	case "pwd":
		outf("/%s\n", s.cwd)
	case "cd":
		target := ""
		if len(args) > 0 {
			var err error
			if target, err = s.resolve(args[0]); err != nil {
				return err
			}
		}
		if !s.v.IsDir(target) {
			return fmt.Errorf("%s: no such folder", args[0])
		}
		s.cwd = target
	case "ls", "dir", "ll":
		return s.ls(args, cmd == "ll")
	case "add":
		fs := newFlagSet("add")
		opts := vault.AddOptions{Dest: s.cwd}
		fs.BoolVar(&opts.Overwrite, "overwrite", false, "")
		pos, err := parseArgs(fs, args)
		if err != nil {
			return err
		}
		if len(pos) == 0 {
			return errors.New("usage: add <files or folders...> (or drag them into this window)")
		}
		return addFiles(s.v, pos, opts)
	case "rm", "del":
		fs := newFlagSet("rm")
		var yes bool
		fs.BoolVar(&yes, "y", false, "")
		pos, err := parseArgs(fs, args)
		if err != nil {
			return err
		}
		if len(pos) == 0 {
			return errors.New("usage: rm <paths...>")
		}
		paths, err := s.resolveAll(pos)
		if err != nil {
			return err
		}
		if err := removePaths(s.v, paths, yes); err != nil {
			return err
		}
		if !s.v.IsDir(s.cwd) {
			s.cwd = ""
		}
	case "x", "extract", "decrypt":
		fs := newFlagSet("x")
		out := "."
		var overwrite, skip bool
		fs.StringVar(&out, "o", ".", "")
		fs.BoolVar(&overwrite, "overwrite", false, "")
		fs.BoolVar(&skip, "skip", false, "")
		pos, err := parseArgs(fs, args)
		if err != nil {
			return err
		}
		if overwrite && skip {
			return conflict("--overwrite", "--skip")
		}
		opts := vault.ExtractOptions{StripPrefix: s.cwd}
		if len(pos) > 0 {
			if opts.Paths, err = s.resolveAll(pos); err != nil {
				return err
			}
		} else if s.cwd != "" {
			opts.Paths = []string{s.cwd}
		}
		switch {
		case overwrite:
			opts.Existing = vault.ExistingOverwrite
		case skip:
			opts.Existing = vault.ExistingSkip
		}
		return extract(s.v, out, opts)
	case "cat":
		if len(args) != 1 {
			return errors.New("usage: cat <file>")
		}
		p, err := s.resolve(args[0])
		if err != nil {
			return err
		}
		return s.v.WriteFile(p, os.Stdout)
	case "verify":
		pb := newProgress("Verifying")
		bad, err := s.v.Verify(pb.update)
		pb.done()
		if err != nil {
			return err
		}
		for _, b := range bad {
			errorf("DAMAGED %s: %v", b.Path, b.Err)
		}
		if len(bad) == 0 {
			outf("OK: all files verified\n")
		}
	case "info":
		return printInfo(s.v.Path())
	default:
		// Dropped files: the terminal pasted one or more existing paths.
		if allExist(w) {
			if confirm(fmt.Sprintf("Add %d dropped item(s) to /%s?", len(w), s.cwd)) {
				return addFiles(s.v, w, vault.AddOptions{Dest: s.cwd})
			}
			return nil
		}
		return fmt.Errorf("unknown command %q (type 'help')", cmd)
	}
	return nil
}

func allExist(paths []string) bool {
	for _, p := range paths {
		if !filepath.IsAbs(p) {
			return false
		}
		if _, err := os.Stat(p); err != nil {
			return false
		}
	}
	return len(paths) > 0
}

func (s *shell) ls(args []string, long bool) error {
	fs := newFlagSet("ls")
	fs.BoolVar(&long, "l", long, "")
	pos, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 1 {
		return errors.New("usage: ls [-l] [folder]")
	}
	dir := s.cwd
	if len(pos) > 0 {
		if dir, err = s.resolve(pos[0]); err != nil {
			return err
		}
		if !s.v.IsDir(dir) {
			return fmt.Errorf("%s: no such folder", pos[0])
		}
	}
	items := s.v.List(dir)
	if len(items) == 0 {
		outf("(empty)\n")
	}
	for _, e := range items {
		name := path.Base(e.Path)
		if e.IsDir() {
			name += "/"
		}
		if !long {
			outf("%s\n", name)
			continue
		}
		if e.IsDir() {
			n, b := s.v.DirStats(e.Path)
			outf("%10s  %-16s  %s  (%d files)\n", vault.FormatBytes(b), "", name, n)
		} else {
			outf("%10s  %s  %s\n", vault.FormatBytes(e.Size), e.ModTime.Local().Format("2006-01-02 15:04"), name)
		}
	}
	return nil
}

// splitArgs splits a command line into words, honoring the quoting that
// terminals use when files are dropped onto them: 'single', "double",
// backslash-escaped spaces (not on Windows), and file:// URIs.
func splitArgs(line string) ([]string, error) {
	var words []string
	var cur strings.Builder
	inWord := false
	var quote rune
	escape := false
	backslashEscapes := runtime.GOOS != "windows"
	for _, r := range line {
		switch {
		case escape:
			_, _ = cur.WriteRune(r) // strings.Builder never fails
			escape = false
		case quote != 0:
			if r == quote {
				quote = 0
			} else if r == '\\' && quote == '"' && backslashEscapes {
				escape = true
			} else {
				_, _ = cur.WriteRune(r) // strings.Builder never fails
			}
		case r == '\'' || r == '"':
			quote = r
			inWord = true
		case r == '\\' && backslashEscapes:
			escape = true
			inWord = true
		case r == ' ' || r == '\t':
			if inWord {
				words = append(words, cur.String())
				cur.Reset()
				inWord = false
			}
		default:
			_, _ = cur.WriteRune(r) // strings.Builder never fails
			inWord = true
		}
	}
	if quote != 0 {
		return nil, errors.New("unterminated quote")
	}
	if inWord {
		words = append(words, cur.String())
	}
	for i, w := range words {
		if strings.HasPrefix(w, "file://") {
			if u, err := url.Parse(w); err == nil {
				p := u.Path
				if runtime.GOOS == "windows" {
					p = filepath.FromSlash(strings.TrimPrefix(p, "/"))
				}
				words[i] = p
			}
		}
	}
	return words, nil
}
