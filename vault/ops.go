package vault

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"golang.org/x/text/unicode/norm"
)

// CleanVaultPath normalizes a user-supplied path inside the vault. It accepts
// either slash style, strips leading/trailing slashes, and returns "" for the
// root.
func CleanVaultPath(p string) (string, error) {
	p = strings.ReplaceAll(p, "\\", "/")
	p = strings.Trim(path.Clean("/"+p), "/")
	if p == "" {
		return "", nil
	}
	if !fs.ValidPath(p) {
		return "", fmt.Errorf("invalid path %q", p)
	}
	return p, nil
}

func joinVault(dir, name string) string {
	if dir == "" {
		return name
	}
	return dir + "/" + name
}

func parents(p string) []string {
	var out []string
	for {
		i := strings.LastIndexByte(p, '/')
		if i < 0 {
			return out
		}
		p = p[:i]
		out = append(out, p)
	}
}

// IsDir reports whether p is a directory in the vault, either explicitly or
// implicitly (because some entry lives below it). "" is the root.
func (v *Vault) IsDir(p string) bool {
	if p == "" {
		return true
	}
	for _, e := range v.entries {
		if (e.Path == p && e.IsDir()) || strings.HasPrefix(e.Path, p+"/") {
			return true
		}
	}
	return false
}

// List returns the direct children of directory dir ("" = root), including
// implicit subdirectories, directories first then files, each sorted by name.
func (v *Vault) List(dir string) []*Entry {
	prefix := ""
	if dir != "" {
		prefix = dir + "/"
	}
	seen := map[string]*Entry{}
	for _, e := range v.entries {
		if !strings.HasPrefix(e.Path, prefix) || e.Path == dir {
			continue
		}
		rest := e.Path[len(prefix):]
		if i := strings.IndexByte(rest, '/'); i >= 0 {
			name := prefix + rest[:i]
			if _, ok := seen[name]; !ok {
				seen[name] = &Entry{Path: name, Type: TypeDir, Mode: 0o755}
			}
			continue
		}
		seen[e.Path] = e
	}
	out := make([]*Entry, 0, len(seen))
	for _, e := range seen {
		out = append(out, e)
	}
	slices.SortFunc(out, func(a, b *Entry) int {
		if a.IsDir() != b.IsDir() {
			if a.IsDir() {
				return -1
			}
			return 1
		}
		return strings.Compare(strings.ToLower(a.Path), strings.ToLower(b.Path))
	})
	return out
}

// DirStats sums the files and bytes below a directory.
func (v *Vault) DirStats(dir string) (files int, bytes int64) {
	prefix := dir + "/"
	for _, e := range v.entries {
		if !e.IsDir() && (dir == "" || strings.HasPrefix(e.Path, prefix)) {
			files++
			bytes += e.Size
		}
	}
	return
}

// Match expands glob patterns (path.Match syntax, e.g. "docs/*.pdf") against
// vault paths. Patterns without wildcards are returned unchanged.
func (v *Vault) Match(patterns []string) ([]string, error) {
	var out []string
	for _, pat := range patterns {
		p, err := CleanVaultPath(pat)
		if err != nil {
			return nil, err
		}
		// Literal paths win, so names containing *, ? or [ still work.
		if !strings.ContainsAny(p, "*?[") || v.find(p) != nil || v.IsDir(p) {
			out = append(out, p)
			continue
		}
		found := false
		cands := map[string]bool{}
		for _, e := range v.entries {
			cands[e.Path] = true
			for _, d := range parents(e.Path) {
				cands[d] = true
			}
		}
		for c := range cands {
			if ok, err := path.Match(p, c); err != nil {
				return nil, fmt.Errorf("bad pattern %q: %w", pat, err)
			} else if ok {
				out = append(out, c)
				found = true
			}
		}
		if !found {
			return nil, fmt.Errorf("no match for %q", pat)
		}
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}

// selectEntries resolves paths (files or directories) to the entries they
// cover, in path order. An empty selection means everything.
func (v *Vault) selectEntries(paths []string) ([]*Entry, error) {
	if len(paths) == 0 {
		return v.entries, nil
	}
	want := map[*Entry]bool{}
	for _, raw := range paths {
		p, err := CleanVaultPath(raw)
		if err != nil {
			return nil, err
		}
		found := p == ""
		for _, e := range v.entries {
			if p == "" || e.Path == p || strings.HasPrefix(e.Path, p+"/") {
				want[e] = true
				found = true
			}
		}
		if !found {
			return nil, fmt.Errorf("%q is not in the vault", raw)
		}
	}
	var out []*Entry
	for _, e := range v.entries {
		if want[e] {
			out = append(out, e)
		}
	}
	return out, nil
}

// ---- add ----

// AddOptions control Add.
type AddOptions struct {
	Dest      string // directory inside the vault ("" = root)
	Overwrite bool   // replace files that already exist in the vault
	Progress  ProgressFunc
	Warn      func(msg string) // non-fatal problems (skipped symlinks, unreadable dirs)
}

// AddResult summarizes an Add.
type AddResult struct {
	Files, Dirs int
	Bytes       int64
	Replaced    []string
}

// ConflictError lists vault paths that already exist.
type ConflictError struct{ Paths []string }

func (e *ConflictError) Error() string {
	n := len(e.Paths)
	show := e.Paths[:min(n, 5)]
	s := fmt.Sprintf("%d item(s) already exist: %s", n, strings.Join(show, ", "))
	if n > len(show) {
		s += ", ..."
	}
	return s
}

func (v *Vault) sameAsVault(fi fs.FileInfo) bool {
	vi, err := os.Stat(v.path)
	return err == nil && os.SameFile(vi, fi)
}

// Add encrypts files and directories (recursively) into the vault.
// Symbolic links inside directories are skipped, not followed.
func (v *Vault) Add(sources []string, opts AddOptions) (*AddResult, error) {
	dest, err := CleanVaultPath(opts.Dest)
	if err != nil {
		return nil, err
	}
	if dest != "" {
		if e := v.find(dest); e != nil && !e.IsDir() {
			return nil, fmt.Errorf("%q is a file, not a folder", dest)
		}
	}
	warn := opts.Warn
	if warn == nil {
		warn = func(string) {}
	}

	existing := map[string]*Entry{}
	implicit := map[string]bool{}
	for _, e := range v.entries {
		existing[e.Path] = e
		for _, d := range parents(e.Path) {
			implicit[d] = true
		}
	}
	var plan []pendingFile
	planned := map[string]bool{}        // path -> isDir, for items being added
	plannedParents := map[string]bool{} // folders implied by items being added
	replaced := map[string]bool{}
	var conflicts []string
	res := &AddResult{}

	addItem := func(vp, disk string, fi fs.FileInfo) error {
		if !fs.ValidPath(vp) {
			warn(fmt.Sprintf("skipping %s: name cannot be stored", disk))
			return nil
		}
		isDir := fi.IsDir()
		for _, d := range parents(vp) {
			if e := existing[d]; e != nil && !e.IsDir() {
				return fmt.Errorf("cannot add %q: %q is a file in the vault", vp, d)
			}
			if pd, ok := planned[d]; ok && !pd {
				return fmt.Errorf("cannot add %q: %q is a file being added", vp, d)
			}
		}
		if !isDir && plannedParents[vp] {
			return fmt.Errorf("a file and a folder would both be stored as %q", vp)
		}
		if old := existing[vp]; old != nil || implicit[vp] {
			switch {
			case isDir && (implicit[vp] || old.IsDir()):
				return nil // merge into the existing folder
			case !isDir && old != nil && !old.IsDir():
				if !opts.Overwrite {
					conflicts = append(conflicts, vp)
					return nil
				}
				replaced[vp] = true
			default:
				return fmt.Errorf("cannot add %q: a %s with that name already exists", vp, map[bool]string{true: "file", false: "folder"}[isDir])
			}
		}
		if pd, ok := planned[vp]; ok {
			if pd && isDir {
				return nil
			}
			return fmt.Errorf("two sources would both be stored as %q", vp)
		}
		planned[vp] = isDir
		for _, d := range parents(vp) {
			plannedParents[d] = true
		}
		e := &Entry{Path: vp, Mode: fi.Mode().Perm(), ModTime: fi.ModTime()}
		if isDir {
			e.Type = TypeDir
			res.Dirs++
		} else {
			e.Type = TypeFile
			e.Size = fi.Size()
			res.Files++
			res.Bytes += fi.Size()
		}
		plan = append(plan, pendingFile{entry: e, diskPath: disk})
		return nil
	}

	for _, src := range sources {
		abs, err := filepath.Abs(src)
		if err != nil {
			return nil, err
		}
		fi, err := os.Stat(abs) // follow a symlink named explicitly
		if err != nil {
			return nil, err
		}
		base := filepath.Base(abs)
		if base == string(filepath.Separator) || base == "." || base == "" || filepath.VolumeName(abs)+string(filepath.Separator) == abs {
			return nil, fmt.Errorf("cannot add a filesystem root (%s); add the folders inside it instead", abs)
		}
		root := joinVault(dest, base)
		switch {
		case fi.Mode().IsRegular():
			if v.sameAsVault(fi) {
				return nil, errors.New("cannot add the vault to itself")
			}
			if err := addItem(root, abs, fi); err != nil {
				return nil, err
			}
		case fi.IsDir():
			// WalkDir does not follow a symlinked root, so resolve it first.
			walkRoot, err := filepath.EvalSymlinks(abs)
			if err != nil {
				return nil, err
			}
			err = filepath.WalkDir(walkRoot, func(p string, d fs.DirEntry, werr error) error {
				if werr != nil {
					if p == walkRoot {
						return werr // the folder that was asked for is unreadable
					}
					warn(fmt.Sprintf("skipping %s: %v", p, werr))
					if d != nil && d.IsDir() {
						return filepath.SkipDir
					}
					return nil
				}
				rel, err := filepath.Rel(walkRoot, p)
				if err != nil {
					return err
				}
				vp := root
				if rel != "." {
					vp = root + "/" + filepath.ToSlash(rel)
				}
				switch t := d.Type(); {
				case t&fs.ModeSymlink != 0:
					warn(fmt.Sprintf("skipping symbolic link %s", p))
					return nil
				case !t.IsDir() && !t.IsRegular():
					warn(fmt.Sprintf("skipping special file %s", p))
					return nil
				}
				info, err := d.Info()
				if err != nil {
					warn(fmt.Sprintf("skipping %s: %v", p, err))
					return nil
				}
				if !info.IsDir() && v.sameAsVault(info) {
					return nil
				}
				return addItem(vp, p, info)
			})
			if err != nil {
				return nil, err
			}
		default:
			return nil, fmt.Errorf("%s: unsupported file type", src)
		}
	}
	if len(conflicts) > 0 {
		return nil, &ConflictError{Paths: conflicts}
	}
	if len(plan) == 0 {
		return res, nil
	}
	var keep []*Entry
	for _, e := range v.entries {
		if !replaced[e.Path] {
			keep = append(keep, e)
		}
	}
	for p := range replaced {
		res.Replaced = append(res.Replaced, p)
	}
	slices.Sort(res.Replaced)
	if err := v.rewrite(v.hdr, keep, plan, opts.Progress); err != nil {
		return nil, err
	}
	return res, nil
}

func (v *Vault) find(p string) *Entry {
	i, ok := slices.BinarySearchFunc(v.entries, p, func(e *Entry, t string) int { return strings.Compare(e.Path, t) })
	if ok {
		return v.entries[i]
	}
	return nil
}

// Find returns the entry at path p, or nil.
func (v *Vault) Find(p string) *Entry {
	p, err := CleanVaultPath(p)
	if err != nil {
		return nil
	}
	return v.find(p)
}

type progressReader struct {
	r  io.Reader
	fn func(int64)
}

func (p *progressReader) Read(b []byte) (int, error) {
	n, err := p.r.Read(b)
	if n > 0 && p.fn != nil {
		p.fn(int64(n))
	}
	return n, err
}

func encryptFile(dek []byte, e *Entry, diskPath string, cw *countingWriter, progress func(int64)) error {
	f, err := os.Open(diskPath)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }() // read-only
	e.id = [fileIDSize]byte(randomBytes(fileIDSize))
	key := fileKey(dek, e.id)
	sw := newStreamWriter(key, cw)
	wipe(key)
	e.offset = cw.n
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(sw, h), &progressReader{f, progress})
	if err != nil {
		return err
	}
	if err := sw.Close(); err != nil {
		return err
	}
	e.Size = n // the file may have changed size since it was listed
	copy(e.SHA256[:], h.Sum(nil))
	e.stored = cw.n - e.offset
	if e.stored != encryptedSize(n) {
		return errors.New("internal error: unexpected ciphertext size")
	}
	return nil
}

// ---- remove ----

// Remove deletes entries (directories recursively) and rewrites the vault so
// their encrypted data is no longer in the file.
func (v *Vault) Remove(paths []string, progress ProgressFunc) ([]*Entry, error) {
	if len(paths) == 0 {
		return nil, nil
	}
	sel, err := v.selectEntries(paths)
	if err != nil {
		return nil, err
	}
	for _, raw := range paths {
		if p, _ := CleanVaultPath(raw); p == "" {
			return nil, errors.New("refusing to remove the vault root; name the items to remove")
		}
	}
	drop := map[*Entry]bool{}
	for _, e := range sel {
		drop[e] = true
	}
	var keep []*Entry
	for _, e := range v.entries {
		if !drop[e] {
			keep = append(keep, e)
		}
	}
	if err := v.rewrite(v.hdr, keep, nil, progress); err != nil {
		return nil, err
	}
	return sel, nil
}

// ---- read / extract / verify ----

// decryptTo decrypts a file entry to w. Every chunk is authenticated as it is
// read; the size and SHA-256 are checked at the end.
func (v *Vault) decryptTo(f io.ReaderAt, e *Entry, w io.Writer, progress func(int64)) error {
	key := fileKey(v.dek, e.id)
	sr := newStreamReader(key, io.NewSectionReader(f, e.offset, e.stored), e.stored)
	wipe(key)
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(w, h), &progressReader{sr, progress})
	if err != nil {
		if errors.Is(err, io.ErrUnexpectedEOF) {
			return ErrCorrupt
		}
		return err
	}
	if n != e.Size || !bytes.Equal(h.Sum(nil), e.SHA256[:]) {
		return ErrCorrupt
	}
	return nil
}

// WriteFile decrypts one file to w, verifying its integrity.
func (v *Vault) WriteFile(p string, w io.Writer) error {
	e := v.Find(p)
	if e == nil || e.IsDir() {
		return fmt.Errorf("%q is not a file in the vault", p)
	}
	f, err := os.Open(v.path)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }() // read-only
	return v.decryptTo(f, e, w, nil)
}

// FileError pairs a vault path with the error it produced.
type FileError struct {
	Path string
	Err  error
}

func (e FileError) Error() string { return e.Path + ": " + e.Err.Error() }

// Verify decrypts every file and checks it against its stored hash. It keeps
// going after a failure so you learn exactly which files are damaged.
func (v *Vault) Verify(progress ProgressFunc) ([]FileError, error) {
	f, err := os.Open(v.path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }() // read-only
	var total, done int64
	for _, e := range v.entries {
		total += e.Size
	}
	var bad []FileError
	for _, e := range v.entries {
		if e.IsDir() {
			continue
		}
		start := done
		err := v.decryptTo(f, e, io.Discard, func(n int64) {
			done += n
			if progress != nil {
				progress(done, total, e.Path)
			}
		})
		done = start + e.Size
		if err != nil {
			bad = append(bad, FileError{e.Path, err})
		}
	}
	return bad, nil
}

// ExistingPolicy says what Extract does when a target file already exists.
type ExistingPolicy int

const (
	ExistingError     ExistingPolicy = iota // fail before writing anything
	ExistingSkip                            // leave the existing file alone
	ExistingOverwrite                       // replace it
)

// ExtractOptions control Extract.
type ExtractOptions struct {
	Paths       []string // files/folders to extract; empty = everything
	StripPrefix string   // vault folder to extract relative to ("" = full paths)
	Existing    ExistingPolicy
	Progress    ProgressFunc
}

// ExtractResult summarizes an Extract.
type ExtractResult struct {
	Files, Dirs int
	Bytes       int64
	Skipped     []string
	Failed      []FileError
}

type extractItem struct {
	e      *Entry
	target string
}

func (v *Vault) planExtract(dest string, opts ExtractOptions) ([]extractItem, []FileError, error) {
	sel, err := v.selectEntries(opts.Paths)
	if err != nil {
		return nil, nil, err
	}
	strip, err := CleanVaultPath(opts.StripPrefix)
	if err != nil {
		return nil, nil, err
	}
	var items []extractItem
	var bad []FileError
	for _, e := range sel {
		rel := e.Path
		if strip != "" {
			if rel == strip {
				continue
			}
			if !strings.HasPrefix(rel, strip+"/") {
				return nil, nil, fmt.Errorf("%q is not inside %q", rel, strip)
			}
			rel = rel[len(strip)+1:]
		}
		// Localize rejects anything that is not a plain relative path on this
		// OS (absolute paths, "..", reserved names), preventing path traversal.
		osRel, err := filepath.Localize(rel)
		if err != nil {
			bad = append(bad, FileError{e.Path, fmt.Errorf("unsafe or unsupported file name: %w", err)})
			continue
		}
		items = append(items, extractItem{e, filepath.Join(dest, osRel)})
	}
	return items, bad, nil
}

// ExtractConflicts lists target files that already exist on disk.
func (v *Vault) ExtractConflicts(dest string, opts ExtractOptions) ([]string, error) {
	items, _, err := v.planExtract(dest, opts)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, it := range items {
		if it.e.IsDir() {
			continue
		}
		if _, err := os.Lstat(it.target); err == nil {
			out = append(out, it.target)
		}
	}
	return out, nil
}

// Extract decrypts entries into dest. Each file is written to a temporary
// name and renamed into place only after its integrity check passes, so a
// damaged or tampered file never appears half-written under its real name.
func (v *Vault) Extract(dest string, opts ExtractOptions) (*ExtractResult, error) {
	items, bad, err := v.planExtract(dest, opts)
	if err != nil {
		return nil, err
	}
	res := &ExtractResult{Failed: bad}
	if opts.Existing == ExistingError {
		c, err := v.ExtractConflicts(dest, opts)
		if err != nil {
			return nil, err
		}
		if len(c) > 0 {
			return nil, &ConflictError{Paths: c}
		}
	}
	if err := os.MkdirAll(dest, 0o700); err != nil {
		return nil, err
	}
	f, err := os.Open(v.path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }() // read-only

	var total, done int64
	for _, it := range items {
		total += it.e.Size
	}
	var created []extractItem      // folders this extraction created
	written := map[string]string{} // filesystem-folded target -> vault path
	for _, it := range items {
		e := it.e
		if e.IsDir() {
			_, statErr := os.Lstat(it.target)
			if err := os.MkdirAll(it.target, 0o700); err != nil {
				res.Failed = append(res.Failed, FileError{e.Path, err})
				continue
			}
			if os.IsNotExist(statErr) {
				created = append(created, it)
			}
			res.Dirs++
			continue
		}
		key := foldPath(it.target)
		if other, ok := written[key]; ok {
			res.Failed = append(res.Failed, FileError{e.Path, fmt.Errorf("name collides with %q on this computer's filesystem", other)})
			done += e.Size
			continue
		}
		if fi, err := os.Lstat(it.target); err == nil {
			switch {
			case opts.Existing == ExistingSkip:
				res.Skipped = append(res.Skipped, e.Path)
				done += e.Size
				continue
			case opts.Existing == ExistingError:
				res.Failed = append(res.Failed, FileError{e.Path, errors.New("target already exists")})
				done += e.Size
				continue
			case !fi.Mode().IsRegular():
				res.Failed = append(res.Failed, FileError{e.Path, errors.New("target exists and is not a regular file")})
				continue
			}
		}
		start := done
		err := v.extractFile(f, e, it.target, func(n int64) {
			done += n
			if opts.Progress != nil {
				opts.Progress(done, total, e.Path)
			}
		})
		done = start + e.Size
		if err != nil {
			res.Failed = append(res.Failed, FileError{e.Path, err})
			continue
		}
		written[key] = e.Path
		res.Files++
		res.Bytes += e.Size
	}
	// Restore modification times of folders we created, deepest first. Folders
	// that already existed are left untouched, and permissions are never
	// loosened: everything extracted is private to the current user.
	for i := len(created) - 1; i >= 0; i-- {
		if d := created[i]; !d.e.ModTime.IsZero() {
			_ = os.Chtimes(d.target, time.Now(), d.e.ModTime) // best effort: a date is not worth failing for
		}
	}
	if len(res.Failed) > 0 {
		return res, fmt.Errorf("%d item(s) could not be extracted", len(res.Failed))
	}
	return res, nil
}

func (v *Vault) extractFile(f io.ReaderAt, e *Entry, target string, progress func(int64)) (err error) {
	dir := filepath.Dir(target)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".cvault-extract-*")
	if err != nil {
		return err
	}
	defer func() {
		if err != nil { // clean up; the original error is what matters
			_ = tmp.Close()
			_ = os.Remove(tmp.Name())
		}
	}()
	if err = v.decryptTo(f, e, tmp, progress); err != nil {
		return err
	}
	if err = tmp.Sync(); err != nil {
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	if err = os.Chmod(tmp.Name(), filePerm(e.Mode)); err != nil {
		return err
	}
	if err = renameRetry(tmp.Name(), target); err != nil {
		return err
	}
	if !e.ModTime.IsZero() {
		_ = os.Chtimes(target, time.Now(), e.ModTime) // best effort: a date is not worth failing for
	}
	return nil
}

// filePerm gives extracted files owner-only access: read/write, plus execute
// if the original was executable by its owner. Stored group/other bits are
// ignored (a vault made on Windows records 0666 for everything).
func filePerm(m fs.FileMode) fs.FileMode {
	return 0o600 | (m.Perm() & 0o100)
}

// foldPath maps a target path to how the filesystem compares names, so that
// two vault entries that would land on the same file are caught. Windows and
// macOS are case-insensitive by default; Windows also ignores trailing dots
// and spaces, and macOS ignores Unicode normalization differences.
func foldPath(p string) string {
	switch runtime.GOOS {
	case "windows":
		parts := strings.Split(p, string(filepath.Separator))
		for i, s := range parts {
			parts[i] = strings.TrimRight(s, ". ")
		}
		return strings.ToLower(norm.NFC.String(strings.Join(parts, string(filepath.Separator))))
	case "darwin", "ios":
		return strings.ToLower(norm.NFC.String(p))
	}
	return p
}
