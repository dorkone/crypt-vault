package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/dorkone/crypt-vault/vault"
)

type stringList []string

func (s *stringList) String() string     { return strings.Join(*s, ",") }
func (s *stringList) Set(v string) error { *s = append(*s, v); return nil }

// conflict reports two options that can't be used together.
func conflict(a, b string) error {
	return fmt.Errorf("%s and %s can't be used together", a, b)
}

// errUsage makes main print the command's usage and exit with status 2.
var errUsage = errors.New("usage")

func newFlagSet(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	return fs
}

// parseArgs parses flags that may appear anywhere among the positional
// arguments (Go's flag package stops at the first positional one).
func parseArgs(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for len(args) > 0 {
		if err := fs.Parse(args); err != nil {
			return nil, fmt.Errorf("%v (see 'crypt-vault help %s')", err, fs.Name())
		}
		rest := fs.Args()
		consumed := len(args) - len(rest)
		if consumed > 0 && args[consumed-1] == "--" {
			pos = append(pos, rest...)
			break
		}
		if len(rest) == 0 {
			break
		}
		pos = append(pos, rest[0])
		args = rest[1:]
	}
	return pos, nil
}

// parseSize parses "512M", "2G", "1.5GiB", "65536K"; a bare number means MiB.
// It returns KiB.
func parseSize(s string) (uint32, error) {
	t := strings.ToUpper(strings.TrimSpace(s))
	t = strings.TrimSuffix(strings.TrimSuffix(t, "IB"), "B")
	mult := 1024.0 // MiB default
	switch {
	case strings.HasSuffix(t, "K"):
		mult, t = 1, t[:len(t)-1]
	case strings.HasSuffix(t, "M"):
		t = t[:len(t)-1]
	case strings.HasSuffix(t, "G"):
		mult, t = 1024*1024, t[:len(t)-1]
	}
	f, err := strconv.ParseFloat(strings.TrimSpace(t), 64)
	if err != nil || f <= 0 || f*mult > float64(^uint32(0)) {
		return 0, fmt.Errorf("invalid size %q (examples: 256M, 1G, 2.5G)", s)
	}
	return uint32(f * mult), nil
}

// kdfFlags select Argon2id parameters.
type kdfFlags struct {
	preset      string
	memory      string
	time        uint
	parallelism uint
}

func (k *kdfFlags) register(fs *flag.FlagSet) {
	fs.StringVar(&k.preset, "preset", "", "")
	fs.StringVar(&k.memory, "memory", "", "")
	fs.StringVar(&k.memory, "m", "", "")
	fs.UintVar(&k.time, "time", 0, "")
	fs.UintVar(&k.time, "t", 0, "")
	fs.UintVar(&k.parallelism, "parallelism", 0, "")
}

func (k *kdfFlags) set() bool {
	return k.preset != "" || k.memory != "" || k.time != 0 || k.parallelism != 0
}

func (k *kdfFlags) params(base vault.KDFParams) (vault.KDFParams, error) {
	p := base
	if k.preset != "" {
		var ok bool
		if p, ok = vault.PresetByName(k.preset); !ok {
			var names []string
			for _, pr := range vault.Presets {
				names = append(names, pr.Name)
			}
			return p, fmt.Errorf("unknown preset %q (choose %s)", k.preset, strings.Join(names, ", "))
		}
	}
	if k.memory != "" {
		m, err := parseSize(k.memory)
		if err != nil {
			return p, err
		}
		p.MemoryKiB = m
	}
	if k.time != 0 {
		p.Time = uint32(min(k.time, 1<<31))
	}
	if k.parallelism != 0 {
		p.Threads = uint8(min(k.parallelism, 255))
	}
	return p, p.Validate()
}

func printKDFSummary(p vault.KDFParams) {
	s := vault.Summarize(p)
	errorf("Key derivation: %s", p)
	errorf("  Estimated unlock time on this computer: ~%s   RAM needed: %s",
		vault.FormatDuration(s.Estimate), vault.FormatBytes(int64(p.MemoryKiB)<<10))
	if s.MemoryWarning != "" {
		errorf("  Warning: %s", s.MemoryWarning)
	}
}

// lockFlags choose how a new (or rekeyed) vault is locked: exactly one of a
// passphrase, a keyfile, or public keys.
type lockFlags struct {
	keyfile        string
	passphrase     bool
	recipients     stringList
	recipientFiles stringList
	kdf            kdfFlags
}

func (k *lockFlags) register(fs *flag.FlagSet, prefix string) {
	if prefix == "" {
		fs.StringVar(&k.keyfile, "k", "", "")
		fs.BoolVar(&k.passphrase, "p", false, "")
		fs.Var(&k.recipients, "r", "")
		fs.Var(&k.recipientFiles, "R", "")
	}
	fs.StringVar(&k.keyfile, prefix+"keyfile", "", "")
	fs.BoolVar(&k.passphrase, prefix+"passphrase", false, "")
	fs.Var(&k.recipients, prefix+"recipient", "")
	fs.Var(&k.recipientFiles, prefix+"recipients-file", "")
	k.kdf.register(fs)
}

func loadRecipients(keys, files []string) ([]*vault.Recipient, error) {
	var out []*vault.Recipient
	for _, s := range keys {
		// Accept a path to a .pub or identity file as well as a literal key.
		if _, err := os.Stat(s); err == nil && !strings.HasPrefix(s, "cvault-pk1-") {
			files = append(files, s)
			continue
		}
		r, err := vault.ParseRecipient(s)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		if strings.Contains(string(data), "CVAULT-SK1-") || strings.Contains(string(data), "CVAULT-ESK1-") {
			r, err := vault.RecipientFromIdentityFile(data)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", f, err)
			}
			out = append(out, r)
			continue
		}
		rs, err := vault.ParseRecipients(string(data))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
		if len(rs) == 0 {
			return nil, fmt.Errorf("%s: no public keys found", f)
		}
		out = append(out, rs...)
	}
	return out, nil
}

// lock builds the vault lock from the flags, prompting for a new passphrase
// when that is the choice (the default). baseKDF seeds the Argon2 settings.
func (k *lockFlags) lock(baseKDF vault.KDFParams) (vault.Lock, error) {
	useKeyfile := k.keyfile != ""
	useKeys := len(k.recipients)+len(k.recipientFiles) > 0
	chosen := 0
	for _, b := range []bool{k.passphrase, useKeyfile, useKeys} {
		if b {
			chosen++
		}
	}
	if chosen > 1 {
		return vault.Lock{}, errors.New("choose one lock: a passphrase, a keyfile, or public keys")
	}
	if k.kdf.set() && (useKeyfile || useKeys) {
		return vault.Lock{}, errors.New("Argon2id settings only apply to a passphrase lock")
	}
	switch {
	case useKeyfile:
		digest, err := vault.KeyfileDigest(k.keyfile)
		if err != nil {
			return vault.Lock{}, fmt.Errorf("keyfile: %w", err)
		}
		errorf("Locking with keyfile %s. Keep a backup: without it the vault cannot be opened.", k.keyfile)
		return vault.KeyfileLock(digest), nil
	case useKeys:
		recips, err := loadRecipients(k.recipients, k.recipientFiles)
		if err != nil {
			return vault.Lock{}, err
		}
		l := vault.PublicKeyLock(recips)
		errorf("Encrypting to %d public key(s):", len(l.Recipients))
		for _, r := range l.Recipients {
			errorf("  %s", r.Fingerprint())
		}
		return l, nil
	}
	kdf, err := k.kdf.params(baseKDF)
	if err != nil {
		return vault.Lock{}, err
	}
	printKDFSummary(kdf)
	pw, err := readNewSecret("passphrase")
	if err != nil {
		return vault.Lock{}, err
	}
	return vault.PassphraseLock(pw, kdf), nil
}

// unlockFlags hold what opens an existing vault. Only the one matching the
// vault's lock may be given.
type unlockFlags struct {
	keyfile  string
	identity string
	passFile string
}

func (u *unlockFlags) register(fs *flag.FlagSet) {
	fs.StringVar(&u.keyfile, "k", "", "")
	fs.StringVar(&u.keyfile, "keyfile", "", "")
	fs.StringVar(&u.identity, "i", "", "")
	fs.StringVar(&u.identity, "identity", "", "")
	fs.StringVar(&u.passFile, "passphrase-file", "", "")
}

func defaultIdentityPath() string { return vault.DefaultIdentityPath() }

func loadIdentity(path string) (*vault.Identity, error) {
	return vault.LoadIdentity(path, func() ([]byte, error) {
		return readSecret(fmt.Sprintf("Passphrase for identity %s: ", path))
	})
}

// open unlocks a vault. Passphrase vaults prompt for the passphrase, keyfile
// vaults need -k, and public-key vaults use -i or your default identity.
func (u *unlockFlags) open(path string) (*vault.Vault, error) {
	info, err := vault.Inspect(path)
	if err != nil {
		return nil, err
	}
	name := filepath.Base(path)
	lock := info.Lock.Type
	for _, o := range []struct {
		given bool
		flag  string
		lock  vault.LockType
	}{
		{u.keyfile != "", "-k", vault.LockKeyfile},
		{u.identity != "", "-i", vault.LockPublicKey},
		{u.passFile != "", "--passphrase-file", vault.LockPassphrase},
	} {
		if o.given && o.lock != lock {
			return nil, fmt.Errorf("%s is locked with %s, so %s doesn't apply", name, lock.Phrase(), o.flag)
		}
	}
	var k vault.Key
	status := false
	switch lock {
	case vault.LockPassphrase:
		if u.passFile != "" {
			data, err := os.ReadFile(u.passFile)
			if err != nil {
				return nil, err
			}
			k.Passphrase = []byte(strings.TrimRight(string(data), "\r\n"))
		} else if k.Passphrase, err = readSecret(fmt.Sprintf("Passphrase for %s: ", name)); err != nil {
			return nil, err
		}
		if stderrIsTerminal() {
			stderrf("Unlocking (%s)...", info.Lock.KDF)
			status = true
		}
	case vault.LockKeyfile:
		if u.keyfile == "" {
			return nil, fmt.Errorf("%s is locked with a keyfile: give it with -k FILE", name)
		}
		if k.Keyfile, err = vault.KeyfileDigest(u.keyfile); err != nil {
			return nil, fmt.Errorf("keyfile: %w", err)
		}
	case vault.LockPublicKey:
		id := u.identity
		if id == "" {
			id = defaultIdentityPath()
			if _, err := os.Stat(id); id == "" || err != nil {
				return nil, fmt.Errorf("%s is locked with public keys: give your private key with -i FILE (or create one with 'crypt-vault keygen')", name)
			}
		}
		if k.Identity, err = loadIdentity(id); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("%s uses an unsupported lock", name)
	}
	v, err := vault.Open(path, k)
	clear(k.Passphrase)
	if status {
		stderrf("\r\033[K")
	}
	return v, err
}
