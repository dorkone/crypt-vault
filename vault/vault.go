package vault

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"
)

// Vault is an unlocked vault file. All mutations rewrite the file to a
// temporary sibling and atomically rename it into place, so an interrupted
// operation never damages the existing vault.
type Vault struct {
	path      string
	hdr       *header
	dek       []byte
	entries   []*Entry
	dataStart int64
	trailer   []byte // trailer of the file as last read/written; detects concurrent changes
}

// ErrChanged is returned when the vault file was modified by someone else
// (another window, program, or user) after it was opened.
var ErrChanged = errors.New("the vault file was changed by another program or window since it was opened; reopen it and try again")

// Lock says how a new vault (or a rekeyed one) is locked: with exactly one
// of a passphrase, a keyfile, or a set of public keys.
type Lock struct {
	Type       LockType
	Passphrase []byte       // LockPassphrase
	KDF        KDFParams    // LockPassphrase
	Keyfile    []byte       // LockKeyfile: the material from KeyfileDigest
	Recipients []*Recipient // LockPublicKey
}

func PassphraseLock(pw []byte, kdf KDFParams) Lock {
	return Lock{Type: LockPassphrase, Passphrase: pw, KDF: kdf}
}

func KeyfileLock(digest []byte) Lock { return Lock{Type: LockKeyfile, Keyfile: digest} }

// PublicKeyLock locks a vault so that the private key of any one of rs opens
// it. Duplicate keys are dropped.
func PublicKeyLock(rs []*Recipient) Lock {
	var out []*Recipient
	seen := map[string]bool{}
	for _, r := range rs {
		if r != nil && !seen[r.String()] {
			seen[r.String()] = true
			out = append(out, r)
		}
	}
	return Lock{Type: LockPublicKey, Recipients: out}
}

func (l Lock) validate() error {
	switch l.Type {
	case LockPassphrase:
		if len(l.Passphrase) == 0 {
			return errors.New("empty passphrase")
		}
		return l.KDF.Validate()
	case LockKeyfile:
		if len(l.Keyfile) != keyfileDigestSize {
			return errors.New("missing keyfile")
		}
	case LockPublicKey:
		if len(l.Recipients) == 0 {
			return errors.New("no public keys given")
		}
		if len(l.Recipients) > maxRecipients {
			return fmt.Errorf("too many public keys (at most %d)", maxRecipients)
		}
		seen := map[string]bool{}
		for _, r := range l.Recipients {
			if r == nil || seen[r.String()] {
				return errors.New("missing or duplicate public key")
			}
			seen[r.String()] = true
		}
	default:
		return errors.New("choose a passphrase, a keyfile, or public keys")
	}
	return nil
}

// Key is what opens a vault. Set only the field that matches the vault's
// lock (see Inspect).
type Key struct {
	Passphrase []byte    // LockPassphrase
	Keyfile    []byte    // LockKeyfile: the material from KeyfileDigest
	Identity   *Identity // LockPublicKey
}

func (k Key) lockType() LockType {
	var t LockType
	n := 0
	if len(k.Passphrase) > 0 {
		t, n = LockPassphrase, n+1
	}
	if len(k.Keyfile) > 0 {
		t, n = LockKeyfile, n+1
	}
	if k.Identity != nil {
		t, n = LockPublicKey, n+1
	}
	if n != 1 {
		return 0
	}
	return t
}

var (
	ErrWrongKeyfile = errors.New("wrong keyfile")
	ErrNotRecipient = errors.New("this vault was not encrypted to your public key")
	// ErrWrongPassphrase (identity.go) is returned for a wrong passphrase.
)

// unlock recovers the DEK and checks the header MAC with it.
func (h *header) unlock(k Key) ([]byte, error) {
	if k.lockType() != h.Lock {
		return nil, fmt.Errorf("this vault is locked with %s", h.Lock.Phrase())
	}
	var dek []byte
	switch h.Lock {
	case LockPassphrase, LockKeyfile:
		secret, wrong := k.Keyfile, ErrWrongKeyfile
		if h.Lock == LockPassphrase {
			// Refuse out-of-range settings before running Argon2 with them.
			if err := h.KDF.Validate(); err != nil {
				return nil, fmt.Errorf("vault header has invalid key-derivation settings: %w", err)
			}
			secret, wrong = k.Passphrase, ErrWrongPassphrase
		}
		kek, err := symmetricKEK(h.Lock, secret, h.Salt, h.KDF)
		if err != nil {
			return nil, err
		}
		dek, err = open(kek, h.Nonce, h.Wrapped, h.wrapAD())
		wipe(kek)
		if err != nil {
			return nil, wrong
		}
	case LockPublicKey:
		for _, s := range h.Stanzas {
			if d, err := k.Identity.unwrap(s.Enc, s.CT); err == nil {
				dek = d
				break
			}
		}
		if dek == nil {
			return nil, ErrNotRecipient
		}
	}
	if len(dek) != keySize || !h.verify(dek) {
		wipe(dek)
		return nil, errors.New("vault header has been tampered with")
	}
	return dek, nil
}

// LockInfo describes a vault's lock without revealing secrets.
type LockInfo struct {
	Type       LockType
	KDF        KDFParams // LockPassphrase
	Recipients int       // LockPublicKey: how many public keys it was encrypted to
}

func (l LockInfo) String() string {
	switch l.Type {
	case LockPassphrase:
		return fmt.Sprintf("passphrase (%s)", l.KDF)
	case LockPublicKey:
		return fmt.Sprintf("public keys: %d recipient(s) (ML-KEM-768 + X25519)", l.Recipients)
	}
	return l.Type.String()
}

func (h *header) info() LockInfo {
	return LockInfo{Type: h.Lock, KDF: h.KDF, Recipients: len(h.Stanzas)}
}

// Info is what can be learned from a vault without unlocking it.
type Info struct {
	Path    string
	Size    int64
	Version int
	Lock    LockInfo
}

// Inspect reads a vault's public header.
func Inspect(path string) (*Info, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }() // read-only
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	h, err := readHeader(bufio.NewReader(f))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &Info{Path: path, Size: st.Size(), Version: formatVersion, Lock: h.info()}, nil
}

// Open unlocks a vault and reads its index.
func Open(path string, k Key) (*Vault, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }() // read-only
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	h, err := readHeader(bufio.NewReader(f))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	dek, err := h.unlock(k)
	if err != nil {
		return nil, err
	}
	v := &Vault{path: path, hdr: h, dek: dek, dataStart: int64(len(h.Raw))}
	if err := v.loadIndex(f, st.Size()); err != nil {
		v.Close()
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return v, nil
}

func (v *Vault) loadIndex(f *os.File, size int64) error {
	if size < v.dataStart+trailerSize {
		return errors.New("vault file is truncated")
	}
	tb := make([]byte, trailerSize)
	if _, err := f.ReadAt(tb, size-trailerSize); err != nil {
		return err
	}
	t, err := decodeTrailer(tb)
	if err != nil {
		return err
	}
	v.trailer = tb
	if t.IndexOffset < v.dataStart || t.IndexLength < tagSize || t.IndexLength > maxIndexSize ||
		t.IndexOffset+t.IndexLength != size-trailerSize {
		return errors.New("vault index location is invalid")
	}
	k := indexKey(v.dek, t.IndexSalt, v.hdr.MAC)
	defer wipe(k)
	sr := newStreamReader(k, io.NewSectionReader(f, t.IndexOffset, t.IndexLength), t.IndexLength)
	raw, err := io.ReadAll(sr)
	if err != nil {
		return fmt.Errorf("cannot decrypt index: %w", err)
	}
	entries, err := decodeIndex(raw, v.dataStart, t.IndexOffset)
	if err != nil {
		return err
	}
	sortEntries(entries)
	v.entries = entries
	return nil
}

func sortEntries(es []*Entry) {
	slices.SortFunc(es, func(a, b *Entry) int { return strings.Compare(a.Path, b.Path) })
}

// Close forgets the vault key.
func (v *Vault) Close() {
	if v.dek != nil {
		wipe(v.dek)
		v.dek = nil
	}
}

func (v *Vault) Path() string { return v.path }

// Entries returns all entries sorted by path. Do not modify them.
func (v *Vault) Entries() []*Entry { return v.entries }

// LockInfo describes how the vault is locked.
func (v *Vault) LockInfo() LockInfo { return v.hdr.info() }

// Create makes a new empty vault at path, locked with l.
func Create(path string, l Lock, overwrite bool) (*Vault, error) {
	if _, err := os.Lstat(path); err == nil && !overwrite {
		return nil, fmt.Errorf("%s already exists", path)
	}
	dek := randomBytes(keySize)
	h, err := newHeader(l, dek)
	if err != nil {
		wipe(dek)
		return nil, err
	}
	v := &Vault{path: path, dek: dek}
	if err := v.rewrite(h, nil, nil, nil); err != nil {
		v.Close()
		return nil, err
	}
	return v, nil
}

// Rekey replaces the vault's lock and re-encrypts every file under a new
// master key. Afterwards the old passphrase, keyfile or private keys no
// longer open this file (copies made earlier still open with them).
func (v *Vault) Rekey(l Lock, progress ProgressFunc) error {
	newDEK := randomBytes(keySize)
	h, err := newHeader(l, newDEK)
	if err != nil {
		wipe(newDEK)
		return err
	}
	old := v.dek
	if err := v.rewriteWith(h, newDEK, v.entries, nil, &rotateOpts{oldDEK: old}, progress); err != nil {
		wipe(newDEK)
		return err
	}
	v.dek = newDEK
	wipe(old)
	return nil
}

// ProgressFunc receives cumulative bytes processed, the total, and the
// entry currently being processed.
type ProgressFunc func(done, total int64, name string)

type pendingFile struct {
	entry    *Entry
	diskPath string
}

type rotateOpts struct{ oldDEK []byte }

func (v *Vault) rewrite(h *header, keep []*Entry, add []pendingFile, progress ProgressFunc) error {
	return v.rewriteWith(h, v.dek, keep, add, nil, progress)
}

type countingWriter struct {
	w io.Writer
	n int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

// rewriteWith writes a complete new vault file next to the old one and
// renames it into place.
func (v *Vault) rewriteWith(h *header, dek []byte, keep []*Entry, add []pendingFile, rot *rotateOpts, progress ProgressFunc) (err error) {
	// Write through a symlinked vault path to its real file.
	target := v.path
	if fi, e := os.Lstat(target); e == nil && fi.Mode()&os.ModeSymlink != 0 {
		if target, err = filepath.EvalSymlinks(target); err != nil {
			return err
		}
	}
	// Existing vault: make sure the file is still the one we opened, and copy
	// from this verified handle.
	var src *os.File
	var srcInfo os.FileInfo
	if v.trailer != nil {
		if src, err = os.Open(target); err != nil {
			return err
		}
		defer func() { _ = src.Close() }() // read-only; closing twice is harmless
		if srcInfo, err = v.checkUnchanged(src); err != nil {
			return err
		}
	}

	dir := filepath.Dir(target)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(target)+".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() {
		if err != nil { // clean up; the original error is what matters
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()

	bw := bufio.NewWriterSize(tmp, 1<<20)
	cw := &countingWriter{w: bw}
	if _, err = cw.Write(h.Raw); err != nil {
		return err
	}
	dataStart := cw.n

	var total, done int64
	for _, e := range keep {
		total += e.stored
	}
	for _, p := range add {
		total += p.entry.Size
	}
	report := func(name string) {
		if progress != nil {
			progress(done, total, name)
		}
	}

	var out []*Entry
	for _, e := range keep {
		ne := *e
		if e.Type == TypeFile {
			ne.offset = cw.n
			sec := io.NewSectionReader(src, e.offset, e.stored)
			if rot != nil {
				// Re-encrypt under the new key.
				ne.id = [fileIDSize]byte(randomBytes(fileIDSize))
				oldKey, newKey := fileKey(rot.oldDEK, e.id), fileKey(dek, ne.id)
				sw := newStreamWriter(newKey, cw)
				_, err = io.Copy(sw, newStreamReader(oldKey, sec, e.stored))
				if err == nil {
					err = sw.Close()
				}
				wipe(oldKey)
				wipe(newKey)
				if err != nil {
					return fmt.Errorf("%s: %w", e.Path, err)
				}
			} else if _, err = io.Copy(cw, sec); err != nil {
				return fmt.Errorf("%s: %w", e.Path, err)
			}
			ne.stored = cw.n - ne.offset
			done += e.stored
			report(e.Path)
		}
		out = append(out, &ne)
	}
	for _, p := range add {
		e := p.entry
		if e.Type == TypeFile {
			if err = encryptFile(dek, e, p.diskPath, cw, func(n int64) {
				done += n
				report(e.Path)
			}); err != nil {
				return fmt.Errorf("%s: %w", p.diskPath, err)
			}
		}
		out = append(out, e)
	}

	// Index + trailer.
	t := &trailer{IndexOffset: cw.n, IndexSalt: randomBytes(saltSize)}
	ik := indexKey(dek, t.IndexSalt, h.MAC)
	sw := newStreamWriter(ik, cw)
	_, err = sw.Write(encodeIndex(out))
	if err == nil {
		err = sw.Close()
	}
	wipe(ik)
	if err != nil {
		return err
	}
	t.IndexLength = cw.n - t.IndexOffset
	trailerBytes := t.encode()
	if _, err = cw.Write(trailerBytes); err != nil {
		return err
	}
	if err = bw.Flush(); err != nil {
		return err
	}
	if err = tmp.Sync(); err != nil {
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	if src != nil {
		_ = src.Close() // read-only; Windows cannot replace a file that is open
		cur, e := os.Stat(target)
		if e != nil || !os.SameFile(cur, srcInfo) || cur.Size() != srcInfo.Size() || !cur.ModTime().Equal(srcInfo.ModTime()) {
			err = ErrChanged
			return err
		}
		// Keep the vault's permissions. If this fails the new file stays
		// owner-only (os.CreateTemp's default), which is the safe side.
		_ = os.Chmod(tmpName, srcInfo.Mode().Perm())
	}
	if err = renameRetry(tmpName, target); err != nil {
		return err
	}
	syncDir(dir)

	sortEntries(out)
	v.hdr, v.entries, v.dataStart, v.trailer = h, out, dataStart, trailerBytes
	return nil
}

// checkUnchanged confirms the file's header and trailer are exactly what this
// handle last read or wrote. Every write uses a fresh random index salt, so
// any other write changes the trailer.
func (v *Vault) checkUnchanged(f *os.File) (os.FileInfo, error) {
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	n := int64(len(v.hdr.Raw))
	if st.Size() < n+trailerSize {
		return nil, ErrChanged
	}
	hdr := make([]byte, n)
	tr := make([]byte, trailerSize)
	if _, err := f.ReadAt(hdr, 0); err != nil {
		return nil, err
	}
	if _, err := f.ReadAt(tr, st.Size()-trailerSize); err != nil {
		return nil, err
	}
	if !bytes.Equal(hdr, v.hdr.Raw) || !bytes.Equal(tr, v.trailer) {
		return nil, ErrChanged
	}
	return st, nil
}

// renameRetry renames, retrying briefly on Windows where antivirus or sync
// tools often hold new files open for a moment.
func renameRetry(from, to string) error {
	var err error
	for i := range 10 {
		if err = os.Rename(from, to); err == nil || runtime.GOOS != "windows" {
			return err
		}
		time.Sleep(time.Duration(i+1) * 50 * time.Millisecond)
	}
	return err
}

func syncDir(dir string) {
	if runtime.GOOS == "windows" {
		return
	}
	// Best effort: some file systems cannot sync a directory.
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
}
