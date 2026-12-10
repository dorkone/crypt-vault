package main

import (
	"bufio"
	"errors"
	"fmt"
	iofs "io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/dorkone/crypt-vault/vault"
)

// ---- new ----

var cmdNew = &command{
	name: "new", aliases: []string{"create"},
	summary: "create a vault, optionally adding files",
	usage: `crypt-vault new [options] <vault> [files or folders...]

Lock (choose one; default: you are prompted for a passphrase):
  -p, --passphrase          lock with a passphrase
  -k, --keyfile FILE        lock with a keyfile (see 'crypt-vault keyfile')
  -r, --recipient KEY|FILE  lock to a public key (post-quantum; repeatable)
  -R, --recipients-file F   lock to every public key listed in F
  With public keys, each listed person opens it with their own private key.
  Include your own key if you want to open it too.

Options:
      --to DIR              folder inside the vault to put the files in
  -f, --force               overwrite an existing vault file
` + kdfHelp("standard"),
	run: runNew,
}

func runNew(args []string) error {
	fs := newFlagSet("new")
	var lf lockFlags
	lf.register(fs, "")
	var to string
	var force bool
	fs.StringVar(&to, "to", "", "")
	fs.BoolVar(&force, "f", false, "")
	fs.BoolVar(&force, "force", false, "")
	pos, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	if len(pos) < 1 {
		return errUsage
	}
	if to != "" && len(pos) < 2 {
		return errors.New("--to only applies when adding files")
	}
	path := pos[0]
	if filepath.Ext(path) == "" {
		path += ".cvault"
	}
	if _, err := os.Stat(path); err == nil && !force {
		return fmt.Errorf("%s already exists (use -f to overwrite)", path)
	}
	for _, src := range pos[1:] {
		if _, err := os.Stat(src); err != nil {
			return err
		}
	}
	lock, err := lf.lock(vault.DefaultKDF())
	if err != nil {
		return err
	}
	v, err := vault.Create(path, lock, force)
	clear(lock.Passphrase)
	if err != nil {
		return err
	}
	defer v.Close()
	errorf("Created %s", path)
	if len(pos) > 1 {
		return addFiles(v, pos[1:], vault.AddOptions{Dest: to})
	}
	return nil
}

func addFiles(v *vault.Vault, srcs []string, opts vault.AddOptions) error {
	pb := newProgress("Encrypting")
	opts.Progress = pb.update
	opts.Warn = func(m string) { pb.done(); errorf("warning: %s", m) }
	start := time.Now()
	res, err := v.Add(srcs, opts)
	pb.done()
	var ce *vault.ConflictError
	if errors.As(err, &ce) {
		return fmt.Errorf("%w\nUse --overwrite to replace them", err)
	}
	if err != nil {
		return err
	}
	errorf("Added %d file(s) (%s) and %d folder(s) in %s", res.Files, vault.FormatBytes(res.Bytes), res.Dirs, vault.FormatDuration(time.Since(start)))
	if len(res.Replaced) > 0 {
		errorf("Replaced: %s", strings.Join(res.Replaced, ", "))
	}
	return nil
}

// ---- add ----

var cmdAdd = &command{
	name:    "add",
	summary: "encrypt files or folders into an existing vault",
	usage: `crypt-vault add [options] <vault> <files or folders...>

Options:
      --to DIR      folder inside the vault to put them in (default: top level)
      --overwrite   replace files that already exist in the vault
` + unlockHelp,
	run: runAdd,
}

func runAdd(args []string) error {
	fs := newFlagSet("add")
	var u unlockFlags
	u.register(fs)
	var opts vault.AddOptions
	fs.StringVar(&opts.Dest, "to", "", "")
	fs.BoolVar(&opts.Overwrite, "overwrite", false, "")
	pos, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	if len(pos) < 2 {
		return errUsage
	}
	v, err := u.open(pos[0])
	if err != nil {
		return err
	}
	defer v.Close()
	return addFiles(v, pos[1:], opts)
}

// ---- rm ----

var cmdRemove = &command{
	name: "rm", aliases: []string{"remove", "del"},
	summary: "remove files or folders from a vault",
	usage: `crypt-vault rm [options] <vault> <paths or patterns...>

Folders are removed with everything in them. Patterns use * and ? (quote them
so your shell doesn't expand them), e.g. 'docs/*.tmp'. The vault is rewritten
so removed data is no longer in the file.

Options:
  -y, --yes     don't ask for confirmation
` + unlockHelp,
	run: runRemove,
}

func runRemove(args []string) error {
	fs := newFlagSet("rm")
	var u unlockFlags
	u.register(fs)
	var yes bool
	fs.BoolVar(&yes, "y", false, "")
	fs.BoolVar(&yes, "yes", false, "")
	pos, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	if len(pos) < 2 {
		return errUsage
	}
	v, err := u.open(pos[0])
	if err != nil {
		return err
	}
	defer v.Close()
	return removePaths(v, pos[1:], yes)
}

func removePaths(v *vault.Vault, patterns []string, yes bool) error {
	paths, err := v.Match(patterns)
	if err != nil {
		return err
	}
	if !yes && stdinIsTerminal() {
		files, dirs := 0, 0
		for _, p := range paths {
			if v.IsDir(p) {
				n, _ := v.DirStats(p)
				files += n
				dirs++
			} else {
				files++
			}
		}
		errorf("About to remove: %s", strings.Join(paths, ", "))
		if !confirm(fmt.Sprintf("Remove %d item(s) (%d file(s), %d folder(s))?", len(paths), files, dirs)) {
			return errors.New("cancelled")
		}
	}
	pb := newProgress("Rewriting")
	removed, err := v.Remove(paths, pb.update)
	pb.done()
	if err != nil {
		return err
	}
	errorf("Removed %d item(s)", len(removed))
	return nil
}

// ---- ls ----

var cmdList = &command{
	name: "ls", aliases: []string{"list"},
	summary: "list a vault's contents",
	usage: `crypt-vault ls [options] <vault> [paths or patterns...]

Options:
  -l, --long    show permissions, size, modification time
      --sha256  show each file's SHA-256 (compare with the original)
` + unlockHelp,
	run: runList,
}

func runList(args []string) error {
	fs := newFlagSet("ls")
	var u unlockFlags
	u.register(fs)
	var long, sha bool
	fs.BoolVar(&long, "l", false, "")
	fs.BoolVar(&long, "long", false, "")
	fs.BoolVar(&sha, "sha256", false, "")
	pos, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	if len(pos) < 1 {
		return errUsage
	}
	if long && sha {
		return conflict("-l", "--sha256")
	}
	v, err := u.open(pos[0])
	if err != nil {
		return err
	}
	defer v.Close()
	entries := v.Entries()
	if len(pos) > 1 {
		paths, err := v.Match(pos[1:])
		if err != nil {
			return err
		}
		entries = slices.DeleteFunc(slices.Clone(entries), func(e *vault.Entry) bool {
			for _, p := range paths {
				if e.Path == p || strings.HasPrefix(e.Path, p+"/") {
					return false
				}
			}
			return true
		})
	}
	w := bufio.NewWriter(os.Stdout)
	var files, dirs int
	var total int64
	for _, e := range entries {
		name := e.Path
		if e.IsDir() {
			name += "/"
			dirs++
		} else {
			files++
			total += e.Size
		}
		switch {
		case sha && !e.IsDir():
			_, _ = fmt.Fprintf(w, "%x  %s\n", e.SHA256, name) // errors surface at Flush
		case sha:
		case long:
			mode := e.Mode
			if e.IsDir() {
				mode |= iofs.ModeDir
			}
			size := vault.FormatBytes(e.Size)
			if e.IsDir() {
				size = "-"
			}
			_, _ = fmt.Fprintf(w, "%s %10s  %s  %s\n", mode, size, e.ModTime.Local().Format("2006-01-02 15:04"), name)
		default:
			_, _ = fmt.Fprintln(w, name)
		}
	}
	if long {
		_, _ = fmt.Fprintf(w, "%d file(s), %d folder(s), %s\n", files, dirs, vault.FormatBytes(total))
	}
	return w.Flush()
}

// ---- extract ----

var cmdExtract = &command{
	name: "extract", aliases: []string{"x", "decrypt"},
	summary: "decrypt files from a vault (here, or to a target folder)",
	usage: `crypt-vault extract [options] <vault> [paths or patterns...]

Decrypts everything, or only the named files/folders, into the current folder
or the -o folder, keeping their paths. Each file is checked before it is
written, so damaged or tampered files are reported and never half-written.

Options:
  -o, --output DIR     target folder (default: current folder)
      --strip DIR      extract relative to this vault folder, e.g. --strip docs
      --overwrite      replace existing files
      --skip-existing  keep existing files
` + unlockHelp,
	run: runExtract,
}

func runExtract(args []string) error {
	fs := newFlagSet("extract")
	var u unlockFlags
	u.register(fs)
	var out, strip string
	var overwrite, skip bool
	fs.StringVar(&out, "o", ".", "")
	fs.StringVar(&out, "output", ".", "")
	fs.StringVar(&strip, "strip", "", "")
	fs.BoolVar(&overwrite, "overwrite", false, "")
	fs.BoolVar(&skip, "skip-existing", false, "")
	pos, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	if len(pos) < 1 {
		return errUsage
	}
	if overwrite && skip {
		return conflict("--overwrite", "--skip-existing")
	}
	v, err := u.open(pos[0])
	if err != nil {
		return err
	}
	defer v.Close()
	var paths []string
	if len(pos) > 1 {
		if paths, err = v.Match(pos[1:]); err != nil {
			return err
		}
	}
	opts := vault.ExtractOptions{Paths: paths, StripPrefix: strip}
	switch {
	case overwrite:
		opts.Existing = vault.ExistingOverwrite
	case skip:
		opts.Existing = vault.ExistingSkip
	}
	return extract(v, out, opts)
}

func extract(v *vault.Vault, out string, opts vault.ExtractOptions) error {
	if opts.Existing == vault.ExistingError {
		conflicts, err := v.ExtractConflicts(out, opts)
		if err != nil {
			return err
		}
		if len(conflicts) > 0 {
			errorf("%d file(s) already exist in %s, e.g. %s", len(conflicts), out, conflicts[0])
			if !stdinIsTerminal() {
				return errors.New("use --overwrite or --skip-existing")
			}
			a, _ := readLine("[o]verwrite, [s]kip existing, or [c]ancel? ")
			switch strings.ToLower(strings.TrimSpace(a)) {
			case "o", "overwrite":
				opts.Existing = vault.ExistingOverwrite
			case "s", "skip":
				opts.Existing = vault.ExistingSkip
			default:
				return errors.New("cancelled")
			}
		}
	}
	pb := newProgress("Decrypting")
	opts.Progress = pb.update
	start := time.Now()
	res, err := v.Extract(out, opts)
	pb.done()
	if res != nil {
		for _, f := range res.Failed {
			errorf("FAILED %s: %v", f.Path, f.Err)
		}
		abs, _ := filepath.Abs(out)
		errorf("Decrypted %d file(s) (%s) to %s in %s", res.Files, vault.FormatBytes(res.Bytes), abs, vault.FormatDuration(time.Since(start)))
		if len(res.Skipped) > 0 {
			errorf("Skipped %d existing file(s)", len(res.Skipped))
		}
	}
	return err
}

// ---- cat ----

var cmdCat = &command{
	name:    "cat",
	summary: "decrypt one file to standard output",
	usage: `crypt-vault cat [options] <vault> <path>

Writes the file to stdout, e.g. 'crypt-vault cat v.cvault notes.txt | less'.
` + unlockHelp,
	run: func(args []string) error {
		fs := newFlagSet("cat")
		var u unlockFlags
		u.register(fs)
		pos, err := parseArgs(fs, args)
		if err != nil {
			return err
		}
		if len(pos) != 2 {
			return errUsage
		}
		v, err := u.open(pos[0])
		if err != nil {
			return err
		}
		defer v.Close()
		w := bufio.NewWriterSize(os.Stdout, 1<<16)
		if err := v.WriteFile(pos[1], w); err != nil {
			_ = w.Flush() // what was decrypted before the error; the error is reported
			return err
		}
		return w.Flush()
	},
}

// ---- verify ----

var cmdVerify = &command{
	name:    "verify",
	summary: "check every file in a vault for damage or tampering",
	usage: `crypt-vault verify [options] <vault>

Decrypts everything in memory (nothing is written) and checks each file's
authentication tags and SHA-256. Run it periodically on cold-storage copies.
` + unlockHelp,
	run: func(args []string) error {
		fs := newFlagSet("verify")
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
		pb := newProgress("Verifying")
		bad, err := v.Verify(pb.update)
		pb.done()
		if err != nil {
			return err
		}
		files, size := v.DirStats("")
		if len(bad) > 0 {
			for _, b := range bad {
				errorf("DAMAGED %s: %v", b.Path, b.Err)
			}
			return fmt.Errorf("%d of %d file(s) failed verification", len(bad), files)
		}
		outf("OK: %d file(s), %s verified\n", files, vault.FormatBytes(size))
		return nil
	},
}

// ---- info / rekey ----

var cmdInfo = &command{
	name:    "info",
	summary: "show how a vault is locked (no unlock needed)",
	usage:   `crypt-vault info <vault>`,
	run: func(args []string) error {
		if len(args) != 1 {
			return errUsage
		}
		return printInfo(args[0])
	},
}

func printInfo(path string) error {
	info, err := vault.Inspect(path)
	if err != nil {
		return err
	}
	outf("Vault:       %s\nSize:        %s\nFormat:      crypt-vault v%d (XChaCha20/ChaCha20-Poly1305, HKDF-SHA256)\nLocked with: %s\n",
		path, vault.FormatBytes(info.Size), info.Version, info.Lock)
	return nil
}

var cmdRekey = &command{
	name: "rekey", aliases: []string{"passwd"},
	summary: "change a vault's passphrase, keyfile or public keys",
	usage: `crypt-vault rekey [unlock options] <vault> [new lock options]

Replaces the vault's lock and re-encrypts everything under a new master key,
so the old passphrase, keyfile or private keys no longer open it. (Copies of
the vault made before still open with the old ones.) Default: you are asked
for a new passphrase, keeping the current Argon2id settings.

New lock (choose one):
  --new-passphrase            a new passphrase
  --new-keyfile FILE          a keyfile
  --new-recipient KEY|FILE    a public key (repeatable)
  --new-recipients-file F     every public key listed in F
` + kdfHelp("") + `
  For a passphrase vault, the current settings are kept unless you give new
  ones; otherwise the default is the standard preset.
` + unlockHelp,
	run: func(args []string) error {
		fs := newFlagSet("rekey")
		var u unlockFlags
		u.register(fs)
		var lf lockFlags
		lf.register(fs, "new-")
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
		base := vault.DefaultKDF()
		if cur := v.LockInfo(); cur.Type == vault.LockPassphrase {
			base = cur.KDF
		}
		lock, err := lf.lock(base)
		if err != nil {
			return err
		}
		pb := newProgress("Re-encrypting")
		err = v.Rekey(lock, pb.update)
		pb.done()
		clear(lock.Passphrase)
		if err != nil {
			return err
		}
		errorf("Vault re-encrypted under a new master key.")
		return printInfo(pos[0])
	},
}

// ---- keys ----

var cmdKeygen = &command{
	name:    "keygen",
	summary: "create a post-quantum key pair, or change its passphrase",
	usage: `crypt-vault keygen [options]
crypt-vault keygen --change-passphrase [-i FILE] [options]

Creates an identity (private key) and prints its public key. Share the public
key (or the .pub file) with people who will send you vaults; they encrypt
with 'crypt-vault new -r <key>'. Compare fingerprints over a call before
trusting a key you received online.

The private key is protected with a passphrase, asked each time it is used.
--change-passphrase changes, adds or removes it. The key itself stays the
same, so your public key and the vaults sent to you are unaffected; copies of
the old file still open with the old passphrase.

Options:
  -o, --output FILE       where to save a new identity (default: your crypt-vault
                          config folder, which is used automatically when
                          opening vaults)
      --no-passphrase     store the private key unencrypted (not recommended)
      --change-passphrase change the passphrase of an existing identity
  -i, --identity FILE     the identity to change (default: your own)
` + kdfHelp("fast") + `
  With --change-passphrase the key's current settings are kept unless you
  give new ones.`,
	run: runKeygen,
}

func runKeygen(args []string) error {
	fs := newFlagSet("keygen")
	var out, ident string
	var noPass, change bool
	var kdf kdfFlags
	fs.StringVar(&out, "o", "", "")
	fs.StringVar(&out, "output", "", "")
	fs.StringVar(&ident, "i", "", "")
	fs.StringVar(&ident, "identity", "", "")
	fs.BoolVar(&noPass, "no-passphrase", false, "")
	fs.BoolVar(&change, "change-passphrase", false, "")
	kdf.register(fs)
	pos, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		return errUsage
	}
	if noPass && kdf.set() {
		return errors.New("Argon2id settings only apply to a passphrase, so they can't be used with --no-passphrase")
	}
	if change {
		if out != "" {
			return errors.New("-o names a new key; give the key to change with -i")
		}
		return changeKeyPassphrase(ident, noPass, &kdf)
	}
	if ident != "" {
		return errors.New("-i names the key to change and needs --change-passphrase; save a new key with -o")
	}
	if out == "" {
		if out = defaultIdentityPath(); out == "" {
			return errors.New("no config folder; use -o")
		}
		if err := os.MkdirAll(filepath.Dir(out), 0o700); err != nil {
			return err
		}
	}
	if strings.EqualFold(filepath.Ext(out), ".pub") {
		return errors.New("the private key file can't end in .pub: the public key is saved under that name")
	}
	if _, err := os.Lstat(out); err == nil {
		return fmt.Errorf("%s already exists; refusing to overwrite a private key", out)
	}
	fast, _ := vault.PresetByName("fast")
	pw, p, err := keyPassphrase(out, noPass, &kdf, fast)
	if err != nil {
		return err
	}
	defer clear(pw)
	id, err := vault.GenerateIdentity()
	if err != nil {
		return err
	}
	if err := vault.SaveIdentity(out, id, pw, p, false); err != nil {
		return err
	}
	r := id.Recipient()
	pubPath := vault.PublicKeyPath(out)
	if err := os.WriteFile(pubPath, vault.PublicKeyFile(r), 0o644); err != nil {
		errorf("warning: could not write %s: %v", pubPath, err)
	}
	errorf("Private key: %s  (back it up; without it you cannot open vaults sent to you)", out)
	errorf("Public key:  %s  (share this)", pubPath)
	errorf("Fingerprint: %s", r.Fingerprint())
	outf("%s\n", r)
	return nil
}

// keyPassphrase asks for the passphrase that will protect a private key, or
// warns when there won't be one.
func keyPassphrase(path string, noPass bool, kdf *kdfFlags, base vault.KDFParams) ([]byte, vault.KDFParams, error) {
	if noPass {
		errorf("Warning: without a passphrase, anyone who can read %s can open every vault sent to you. Only do this if it is on an encrypted disk.", path)
		return nil, vault.KDFParams{}, nil
	}
	p, err := kdf.params(base)
	if err != nil {
		return nil, p, err
	}
	printKDFSummary(p)
	pw, err := readNewSecret("passphrase for the private key")
	return pw, p, err
}

// changeKeyPassphrase changes, adds or removes the passphrase of an
// identity file. The current passphrase is checked first.
func changeKeyPassphrase(path string, noPass bool, kdf *kdfFlags) error {
	if path == "" {
		if path = defaultIdentityPath(); path == "" {
			return errors.New("no config folder; give the key with -i")
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	cur, protected, err := vault.IdentityProtection(data)
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	if noPass && !protected {
		return fmt.Errorf("%s already has no passphrase", path)
	}
	id, err := vault.ParseIdentity(data, func() ([]byte, error) {
		return readSecret(fmt.Sprintf("Current passphrase for %s: ", path))
	})
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	base, _ := vault.PresetByName("fast")
	if protected {
		base = cur
	}
	pw, p, err := keyPassphrase(path, noPass, kdf, base)
	if err != nil {
		return err
	}
	defer clear(pw)
	if err := vault.SaveIdentity(path, id, pw, p, true); err != nil {
		return err
	}
	switch {
	case noPass:
		errorf("Removed the passphrase from %s. Copies of the old file still need the old passphrase.", path)
	case protected:
		errorf("Changed the passphrase of %s. Copies of the old file still open with the old passphrase.", path)
	default:
		errorf("Added a passphrase to %s. Copies of the old file are still unprotected: delete them.", path)
	}
	errorf("The key itself is unchanged, so your public key and the vaults sent to you are unaffected.")
	return nil
}

var cmdPubkey = &command{
	name:    "pubkey",
	summary: "print the public key of an identity",
	usage:   "crypt-vault pubkey [identity file]   (default: your keygen identity)",
	run: func(args []string) error {
		if len(args) > 1 {
			return errUsage
		}
		path := defaultIdentityPath()
		if len(args) > 0 {
			path = args[0]
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		r, err := vault.RecipientFromIdentityFile(data)
		if err != nil {
			id, err2 := loadIdentity(path)
			if err2 != nil {
				return err2
			}
			r = id.Recipient()
		}
		errorf("Fingerprint: %s", r.Fingerprint())
		outf("%s\n", r)
		return nil
	},
}

var cmdKeyfile = &command{
	name:    "keyfile",
	summary: "generate a random keyfile",
	usage: `crypt-vault keyfile <output file>

Writes 256 random bits in a printable form, for locking vaults with -k. Keep
a backup: a vault locked with a keyfile cannot be opened without it. The
backup can be on paper: typed back in later, case, spaces and dashes don't
matter and a checksum catches typos. Any existing file can also be used as a
keyfile, as long as it never changes.

  crypt-vault keyfile archive.key && crypt-vault new -k archive.key archive.cvault ~/Photos`,
	run: func(args []string) error {
		if len(args) != 1 {
			return errUsage
		}
		if err := vault.WriteNewKeyfile(args[0]); err != nil {
			return err
		}
		errorf("Wrote %s. Anyone holding it can open vaults locked with it, and without it they cannot be opened: keep a backup, away from the vaults.", args[0])
		return nil
	},
}

var cmdBench = &command{
	name:    "bench",
	summary: "estimate passphrase hardening time for Argon2id settings",
	usage: `crypt-vault bench [options]

With no options, shows the estimated unlock time for each preset on this
computer. With settings, shows that estimate; add --run to measure for real.
` + kdfHelp("standard") + `
      --run               perform one real derivation and time it`,
	run: func(args []string) error {
		fs := newFlagSet("bench")
		var kdf kdfFlags
		kdf.register(fs)
		var run bool
		fs.BoolVar(&run, "run", false, "")
		pos, err := parseArgs(fs, args)
		if err != nil {
			return err
		}
		if len(pos) > 0 {
			return errUsage
		}
		if run && !kdf.set() {
			return errors.New("--run measures one setting: add --preset, -m, -t or --parallelism")
		}
		if !kdf.set() {
			outf("%-10s %10s %6s %4s %12s  %s\n", "PRESET", "MEMORY", "TIME", "P", "EST. UNLOCK", "")
			for _, p := range vault.Presets {
				outf("%-10s %10s %6d %4d %12s  %s\n", p.Name, vault.FormatBytes(int64(p.Params.MemoryKiB)<<10),
					p.Params.Time, p.Params.Threads, "~"+vault.FormatDuration(vault.EstimateDuration(p.Params)), p.Description)
			}
			if m := vault.SystemMemory(); m > 0 {
				outf("\nThis computer has %s of RAM. Every computer that opens a vault needs the vault's memory setting free.\n", vault.FormatBytes(int64(m)))
			}
			return nil
		}
		p, err := kdf.params(vault.DefaultKDF())
		if err != nil {
			return err
		}
		outf("%s\n", vault.Summarize(p))
		if run {
			d, err := vault.Measure(p)
			if err != nil {
				return err
			}
			outf("Measured: %s\n", vault.FormatDuration(d))
		}
		return nil
	},
}
