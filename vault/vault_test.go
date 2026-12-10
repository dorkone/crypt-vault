package vault

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

var testKDF = KDFParams{MemoryKiB: MinMemoryKiB, Time: 1, Threads: 1}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func pw(s string) func() ([]byte, error) {
	return func() ([]byte, error) { return []byte(s), nil }
}

func writeFile(t *testing.T, p string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, data, 0o640); err != nil {
		t.Fatal(err)
	}
}

func pattern(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i*7 + i/251)
	}
	return b
}

// makeTree creates a sample directory and returns path -> contents.
func makeTree(t *testing.T, root string) map[string][]byte {
	files := map[string][]byte{
		"docs/a.txt":          []byte("hello"),
		"docs/empty.txt":      {},
		"docs/sub/big.bin":    pattern(3*chunkSize + 17),
		"docs/sub/exact.bin":  pattern(chunkSize),
		"docs/sub/text.log":   bytes.Repeat([]byte("log line "), 5000),
		"docs/with space.txt": []byte("spaces"),
		"docs/ünïcødé-名前.txt": []byte("unicode"),
	}
	for p, d := range files {
		writeFile(t, filepath.Join(root, filepath.FromSlash(p)), d)
	}
	if err := os.MkdirAll(filepath.Join(root, "docs", "emptydir"), 0o755); err != nil {
		t.Fatal(err)
	}
	return files
}

func checkTree(t *testing.T, root string, files map[string][]byte) {
	t.Helper()
	for p, want := range files {
		got, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(p)))
		if err != nil {
			t.Errorf("%s: %v", p, err)
			continue
		}
		if !bytes.Equal(got, want) {
			t.Errorf("%s: content mismatch (%d vs %d bytes)", p, len(got), len(want))
		}
	}
}

func TestStream(t *testing.T) {
	key := randomBytes(keySize)
	for _, n := range []int{0, 1, chunkSize - 1, chunkSize, chunkSize + 1, 3 * chunkSize, 3*chunkSize + 5} {
		var buf bytes.Buffer
		w := newStreamWriter(key, &buf)
		data := pattern(n)
		// write in odd-sized pieces
		for i := 0; i < len(data); i += 1000 {
			_, err := w.Write(data[i:min(i+1000, len(data))])
			must(t, err)
		}
		must(t, w.Close())
		if int64(buf.Len()) != encryptedSize(int64(n)) {
			t.Fatalf("n=%d: size %d, want %d", n, buf.Len(), encryptedSize(int64(n)))
		}
		got, err := io.ReadAll(newStreamReader(key, bytes.NewReader(buf.Bytes()), int64(buf.Len())))
		if err != nil || !bytes.Equal(got, data) {
			t.Fatalf("n=%d: roundtrip failed: %v", n, err)
		}
		ct := buf.Bytes()
		// Truncation at a chunk boundary must be detected.
		if n > chunkSize {
			_, err := io.ReadAll(newStreamReader(key, bytes.NewReader(ct[:encChunkSize]), encChunkSize))
			if !errors.Is(err, ErrCorrupt) {
				t.Fatalf("n=%d: truncation not detected: %v", n, err)
			}
		}
		// Any bit flip must be detected.
		bad := bytes.Clone(ct)
		bad[len(bad)/2] ^= 1
		if _, err := io.ReadAll(newStreamReader(key, bytes.NewReader(bad), int64(len(bad)))); !errors.Is(err, ErrCorrupt) {
			t.Fatalf("n=%d: bit flip not detected: %v", n, err)
		}
	}
}

func TestPassphraseRoundtrip(t *testing.T) {
	dir := t.TempDir()
	files := makeTree(t, filepath.Join(dir, "src"))
	vp := filepath.Join(dir, "v.cvault")
	v, err := Create(vp, PassphraseLock([]byte("correct horse"), testKDF), false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Add([]string{filepath.Join(dir, "src", "docs")}, AddOptions{}); err != nil {
		t.Fatal(err)
	}
	v.Close()

	if _, err := Open(vp, Key{Passphrase: []byte("wrong")}); !errors.Is(err, ErrWrongPassphrase) {
		t.Fatalf("wrong passphrase: got %v", err)
	}
	v, err = Open(vp, Key{Passphrase: []byte("correct horse")})
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()
	if e := v.Find("docs/emptydir"); e == nil || !e.IsDir() {
		t.Fatal("empty directory not stored")
	}
	if bad, err := v.Verify(nil); err != nil || len(bad) > 0 {
		t.Fatalf("verify: %v %v", err, bad)
	}
	out := filepath.Join(dir, "out")
	res, err := v.Extract(out, ExtractOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if res.Files != len(files) {
		t.Fatalf("extracted %d files, want %d", res.Files, len(files))
	}
	checkTree(t, out, files)
	if st, err := os.Stat(filepath.Join(out, "docs", "emptydir")); err != nil || !st.IsDir() {
		t.Fatal("empty dir not extracted")
	}
	if runtime.GOOS != "windows" {
		st, _ := os.Stat(filepath.Join(out, "docs", "a.txt"))
		if st.Mode().Perm() != 0o600 {
			t.Fatalf("extracted file mode %v, want owner-only 0600", st.Mode().Perm())
		}
	}
	// Extracting again must refuse to overwrite by default.
	var ce *ConflictError
	if _, err := v.Extract(out, ExtractOptions{}); !errors.As(err, &ce) {
		t.Fatalf("expected conflict, got %v", err)
	}
	res, err = v.Extract(out, ExtractOptions{Existing: ExistingSkip})
	if err != nil || len(res.Skipped) != len(files) {
		t.Fatalf("skip: %v %d", err, len(res.Skipped))
	}
	// No temp files left behind.
	must(t, filepath.WalkDir(out, func(p string, d os.DirEntry, err error) error {
		if strings.Contains(p, ".cvault-extract-") {
			t.Errorf("leftover temp file %s", p)
		}
		return err
	}))
}

func TestSelectiveExtractAndStrip(t *testing.T) {
	dir := t.TempDir()
	files := makeTree(t, filepath.Join(dir, "src"))
	vp := filepath.Join(dir, "v.cvault")
	v, err := Create(vp, KeyfileLock(bytes.Repeat([]byte{1}, 64)), false)
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()
	if _, err := v.Add([]string{filepath.Join(dir, "src", "docs")}, AddOptions{Dest: "backup/2026"}); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "out")
	if _, err := v.Extract(out, ExtractOptions{Paths: []string{"backup/2026/docs/sub"}, StripPrefix: "backup/2026/docs"}); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(out, "sub", "big.bin"))
	if err != nil || !bytes.Equal(got, files["docs/sub/big.bin"]) {
		t.Fatal("stripped extract failed")
	}
	if _, err := os.Stat(filepath.Join(out, "a.txt")); err == nil {
		t.Fatal("extracted unselected file")
	}
	m, err := v.Match([]string{"backup/2026/docs/*.txt"})
	if err != nil || len(m) != 4 {
		t.Fatalf("match: %v %v", m, err)
	}
	if l := v.List("backup/2026/docs"); len(l) != 6 || !l[0].IsDir() {
		t.Fatalf("list: %d entries", len(l))
	}
}

func TestLocks(t *testing.T) {
	dir := t.TempDir()
	kf := filepath.Join(dir, "key.txt")
	if err := WriteNewKeyfile(kf); err != nil {
		t.Fatal(err)
	}
	digest, err := KeyfileDigest(kf)
	if err != nil {
		t.Fatal(err)
	}
	other := bytes.Repeat([]byte{9}, keyfileDigestSize)
	alice, _ := GenerateIdentity()
	bob, _ := GenerateIdentity()
	eve, _ := GenerateIdentity()

	locks := map[string]Lock{
		"passphrase": PassphraseLock([]byte("pass"), testKDF),
		"keyfile":    KeyfileLock(digest),
		"public":     PublicKeyLock([]*Recipient{alice.Recipient(), bob.Recipient(), alice.Recipient()}),
	}
	wantInfo := map[string]LockInfo{
		"passphrase": {Type: LockPassphrase, KDF: testKDF},
		"keyfile":    {Type: LockKeyfile},
		"public":     {Type: LockPublicKey, Recipients: 2}, // duplicate dropped
	}
	cases := []struct {
		lock string
		name string
		k    Key
		err  error // nil = opens
	}{
		{"passphrase", "right", Key{Passphrase: []byte("pass")}, nil},
		{"passphrase", "wrong", Key{Passphrase: []byte("nope")}, ErrWrongPassphrase},
		{"passphrase", "keyfile given", Key{Keyfile: digest}, errMismatch},
		{"passphrase", "nothing", Key{}, errMismatch},
		{"passphrase", "two things", Key{Passphrase: []byte("pass"), Keyfile: digest}, errMismatch},
		{"keyfile", "right", Key{Keyfile: digest}, nil},
		{"keyfile", "wrong", Key{Keyfile: other}, ErrWrongKeyfile},
		{"keyfile", "passphrase given", Key{Passphrase: []byte("pass")}, errMismatch},
		{"public", "alice", Key{Identity: alice}, nil},
		{"public", "bob", Key{Identity: bob}, nil},
		{"public", "eve", Key{Identity: eve}, ErrNotRecipient},
		{"public", "passphrase given", Key{Passphrase: []byte("pass")}, errMismatch},
	}
	for name, l := range locks {
		vp := filepath.Join(dir, name+".cvault")
		v, err := Create(vp, l, false)
		if err != nil {
			t.Fatal(err)
		}
		v.Close()
		info, err := Inspect(vp)
		if err != nil || info.Lock != wantInfo[name] {
			t.Errorf("%s: inspect %+v %v", name, info, err)
		}
	}
	for _, c := range cases {
		v, err := Open(filepath.Join(dir, c.lock+".cvault"), c.k)
		switch {
		case c.err == nil && err != nil:
			t.Errorf("%s/%s: %v", c.lock, c.name, err)
		case c.err == errMismatch && (err == nil || !strings.Contains(err.Error(), "locked with")):
			t.Errorf("%s/%s: want a 'locked with' error, got %v", c.lock, c.name, err)
		case c.err != nil && c.err != errMismatch && !errors.Is(err, c.err):
			t.Errorf("%s/%s: want %v, got %v", c.lock, c.name, c.err, err)
		}
		if v != nil {
			v.Close()
		}
	}

	// Invalid locks are refused.
	for name, l := range map[string]Lock{
		"no type":         {},
		"empty pass":      PassphraseLock(nil, testKDF),
		"bad kdf":         PassphraseLock([]byte("x"), KDFParams{MemoryKiB: 1, Time: 1, Threads: 1}),
		"short keyfile":   KeyfileLock([]byte("short")),
		"no recipients":   PublicKeyLock(nil),
		"duplicate (raw)": {Type: LockPublicKey, Recipients: []*Recipient{alice.Recipient(), alice.Recipient()}},
	} {
		if _, err := Create(filepath.Join(dir, "bad.cvault"), l, true); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

var errMismatch = errors.New("lock mismatch")

func TestAddRemoveOverwrite(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "a.txt"), []byte("one"))
	writeFile(t, filepath.Join(dir, "b.bin"), pattern(500000))
	vp := filepath.Join(dir, "v.cvault")
	v, err := Create(vp, PassphraseLock([]byte("x"), testKDF), false)
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()
	if _, err := v.Add([]string{filepath.Join(dir, "a.txt"), filepath.Join(dir, "b.bin")}, AddOptions{}); err != nil {
		t.Fatal(err)
	}
	before, _ := os.Stat(vp)

	writeFile(t, filepath.Join(dir, "a.txt"), []byte("two"))
	var ce *ConflictError
	if _, err := v.Add([]string{filepath.Join(dir, "a.txt")}, AddOptions{}); !errors.As(err, &ce) {
		t.Fatalf("expected conflict, got %v", err)
	}
	if r, err := v.Add([]string{filepath.Join(dir, "a.txt")}, AddOptions{Overwrite: true}); err != nil || len(r.Replaced) != 1 {
		t.Fatalf("overwrite: %v", err)
	}
	var buf bytes.Buffer
	if err := v.WriteFile("a.txt", &buf); err != nil || buf.String() != "two" {
		t.Fatalf("overwritten content %q %v", buf.String(), err)
	}
	if _, err := v.Remove([]string{"b.bin"}, nil); err != nil {
		t.Fatal(err)
	}
	after, _ := os.Stat(vp)
	if after.Size() >= before.Size()-400000 {
		t.Fatalf("removed data still in file: %d -> %d", before.Size(), after.Size())
	}
	if _, err := v.Remove([]string{"nope"}, nil); err == nil {
		t.Fatal("removing missing path succeeded")
	}
	// Adding the vault into itself is refused.
	if _, err := v.Add([]string{vp}, AddOptions{}); err == nil {
		t.Fatal("added vault to itself")
	}
	// Adding the folder containing the vault skips the vault file.
	if _, err := v.Add([]string{dir}, AddOptions{Dest: "self"}); err != nil {
		t.Fatal(err)
	}
	for _, e := range v.Entries() {
		if strings.HasSuffix(e.Path, ".cvault") {
			t.Fatalf("vault included itself as %s", e.Path)
		}
	}
	// Reopen to make sure on-disk state matches.
	v2, err := Open(vp, Key{Passphrase: []byte("x")})
	if err != nil {
		t.Fatal(err)
	}
	defer v2.Close()
	if len(v2.Entries()) != len(v.Entries()) {
		t.Fatal("entry count mismatch after reopen")
	}
}

func TestTamper(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "a.bin"), pattern(200000))
	writeFile(t, filepath.Join(dir, "b.bin"), pattern(1000))
	vp := filepath.Join(dir, "v.cvault")
	v, err := Create(vp, PassphraseLock([]byte("x"), testKDF), false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Add([]string{filepath.Join(dir, "a.bin"), filepath.Join(dir, "b.bin")}, AddOptions{}); err != nil {
		t.Fatal(err)
	}
	a := v.Find("a.bin")
	hdrLen := len(v.hdr.Raw)
	v.Close()
	orig, _ := os.ReadFile(vp)
	creds := Key{Passphrase: []byte("x")}

	flip := func(off int64) {
		b := bytes.Clone(orig)
		b[off] ^= 0x40
		must(t, os.WriteFile(vp, b, 0o600))
	}
	// Inside file a's data: only a fails verification; b is still readable.
	flip(a.offset + 100000)
	v, err = Open(vp, creds)
	if err != nil {
		t.Fatal(err)
	}
	bad, _ := v.Verify(nil)
	if len(bad) != 1 || bad[0].Path != "a.bin" {
		t.Fatalf("verify: %v", bad)
	}
	res, err := v.Extract(filepath.Join(dir, "out"), ExtractOptions{})
	if err == nil || res.Files != 1 || len(res.Failed) != 1 {
		t.Fatalf("extract of damaged vault: %v %+v", err, res)
	}
	if _, err := os.Stat(filepath.Join(dir, "out", "a.bin")); err == nil {
		t.Fatal("damaged file was written")
	}
	v.Close()
	// Header slot data, header MAC, and index must all be protected.
	for _, off := range []int64{20, int64(hdrLen - 5), int64(len(orig) - trailerSize - 20)} {
		flip(off)
		if v, err := Open(vp, creds); err == nil {
			v.Close()
			t.Errorf("tamper at %d not detected", off)
		}
	}
	// Truncated file.
	must(t, os.WriteFile(vp, orig[:len(orig)-10], 0o600))
	if _, err := Open(vp, creds); err == nil {
		t.Error("truncation not detected")
	}
}

func TestIndexRejectsUnsafePaths(t *testing.T) {
	for _, p := range []string{"../evil", "/abs", "a/../../b", "a//b", "", ".", "a/./b"} {
		e := &Entry{Path: p, Type: TypeDir}
		if _, err := decodeIndex(encodeIndex([]*Entry{e}), 0, 0); err == nil {
			t.Errorf("accepted %q", p)
		}
	}
}

func TestIndexIsStrict(t *testing.T) {
	file := &Entry{Path: "f", Type: TypeFile, Size: 10, offset: 100}
	dir := &Entry{Path: "d", Type: TypeDir}
	dataEnd := 100 + encryptedSize(10)
	good := encodeIndex([]*Entry{file, dir})
	if es, err := decodeIndex(good, 100, dataEnd); err != nil || es[0].stored != encryptedSize(10) {
		t.Fatalf("valid index rejected: %v", err)
	}
	cases := map[string]struct {
		b       []byte
		dataEnd int64
	}{
		"trailing byte":       {append(bytes.Clone(good), 0), dataEnd},
		"file past data area": {good, dataEnd - 1},
		"truncated":           {good[:len(good)-1], dataEnd},
		"dir with a size":     {encodeIndex([]*Entry{{Path: "d", Type: TypeDir, Size: 1}}), dataEnd},
		"duplicate":           {encodeIndex([]*Entry{file, file}), dataEnd},
	}
	for name, c := range cases {
		if _, err := decodeIndex(c.b, 100, c.dataEnd); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestRekey(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "a.txt"), bytes.Repeat([]byte("abc"), 100000))
	writeFile(t, filepath.Join(dir, "b.bin"), pattern(3*chunkSize+1))
	vp := filepath.Join(dir, "v.cvault")
	v, _ := Create(vp, PassphraseLock([]byte("old"), testKDF), false)
	if _, err := v.Add([]string{filepath.Join(dir, "a.txt"), filepath.Join(dir, "b.bin")}, AddOptions{}); err != nil {
		t.Fatal(err)
	}
	old := bytes.Clone(v.dek)
	oldIDs := map[string][fileIDSize]byte{}
	for _, e := range v.Entries() {
		oldIDs[e.Path] = e.id
	}
	// Passphrase -> keyfile: a new master key and new file ids.
	kf := bytes.Repeat([]byte{3}, keyfileDigestSize)
	if err := v.Rekey(KeyfileLock(kf), nil); err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(old, v.dek) {
		t.Fatal("master key unchanged")
	}
	for _, e := range v.Entries() {
		if e.id == oldIDs[e.Path] {
			t.Fatalf("%s kept its file id", e.Path)
		}
	}
	if v.LockInfo().Type != LockKeyfile {
		t.Fatal("lock type not updated")
	}
	v.Close()
	if _, err := Open(vp, Key{Passphrase: []byte("old")}); err == nil {
		t.Fatal("old passphrase still works")
	}
	v, err := Open(vp, Key{Keyfile: kf})
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()
	if bad, _ := v.Verify(nil); len(bad) > 0 {
		t.Fatal(bad)
	}
	// An invalid new lock leaves the vault untouched and usable.
	if err := v.Rekey(PassphraseLock(nil, testKDF), nil); err == nil {
		t.Fatal("rekeyed with an empty passphrase")
	}
	if _, err := v.Add([]string{filepath.Join(dir, "a.txt")}, AddOptions{Dest: "again"}); err != nil {
		t.Fatal(err)
	}
}

func TestIdentityEncoding(t *testing.T) {
	id, err := GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	r := id.Recipient()
	r2, err := ParseRecipient(r.String())
	if err != nil || r2.String() != r.String() || r2.Fingerprint() != r.Fingerprint() {
		t.Fatalf("recipient roundtrip: %v", err)
	}
	s := r.String()
	corrupt := s[:100] + string(s[100]^1) + s[101:]
	if _, err := ParseRecipient(corrupt); err == nil {
		t.Fatal("corrupted public key accepted")
	}
	list, err := ParseRecipients("# team\n" + s + "  # alice\n\n" + s + "\n")
	if err != nil || len(list) != 2 {
		t.Fatalf("recipients file: %v", err)
	}

	for _, pass := range []string{"", "secret"} {
		data, err := identityFile(id, []byte(pass), testKDF, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		kdf, protected, err := IdentityProtection(data)
		if err != nil || protected != (pass != "") || (protected && kdf != testKDF) {
			t.Fatalf("protection reported as %v %v %v", protected, kdf, err)
		}
		got, err := ParseIdentity(data, pw(pass))
		if err != nil {
			t.Fatal(err)
		}
		if got.Recipient().String() != s {
			t.Fatal("identity roundtrip changed key")
		}
		if pass != "" {
			if _, err := ParseIdentity(data, pw("bad")); !errors.Is(err, ErrWrongPassphrase) {
				t.Fatalf("wrong identity passphrase: %v", err)
			}
		}
		rr, err := RecipientFromIdentityFile(data)
		if err != nil || rr.String() != s {
			t.Fatal("public key comment missing")
		}
	}
}

// TestSaveIdentity covers creating key files and changing their passphrase.
func TestSaveIdentity(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "identity.txt")
	id, _ := GenerateIdentity()
	pub := id.Recipient().String()
	if err := SaveIdentity(path, id, []byte("first"), testKDF, false); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(path)
	if err := SaveIdentity(path, id, nil, testKDF, false); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("overwrote an existing key: %v", err)
	}
	if err := SaveIdentity(filepath.Join(dir, "me.pub"), id, nil, testKDF, false); err == nil {
		t.Fatal("saved a private key under a .pub name")
	}
	other, _ := GenerateIdentity()
	if err := SaveIdentity(path, other, []byte("x"), testKDF, true); err == nil || !strings.Contains(err.Error(), "different key") {
		t.Fatalf("replaced a key with a different one: %v", err)
	}
	if after, _ := os.ReadFile(path); !bytes.Equal(after, before) {
		t.Fatal("a refused save changed the file")
	}
	created, _ := identityCreated(before)

	load := func(pass string) (*Identity, error) {
		f := pw(pass)
		if pass == "" {
			f = nil
		}
		return LoadIdentity(path, f)
	}
	check := func(pass string, protected bool) {
		t.Helper()
		got, err := load(pass)
		if err != nil || got.Recipient().String() != pub {
			t.Fatalf("load with %q: %v", pass, err)
		}
		data, _ := os.ReadFile(path)
		if _, p, _ := IdentityProtection(data); p != protected {
			t.Fatalf("protected = %v", p)
		}
		if c, ok := identityCreated(data); !ok || !c.Equal(created) {
			t.Fatalf("creation date changed from %v to %v", created, c)
		}
		if runtime.GOOS != "windows" {
			if st, _ := os.Stat(path); st.Mode().Perm() != 0o600 {
				t.Fatalf("mode %v", st.Mode().Perm())
			}
		}
	}

	// Change the passphrase, remove it, add one back.
	strong := KDFParams{MemoryKiB: 2 * MinMemoryKiB, Time: 2, Threads: 2}
	steps := []struct {
		pass string
		kdf  KDFParams
	}{{"second", strong}, {"", KDFParams{}}, {"third", testKDF}}
	prev := "first"
	for _, s := range steps {
		got, err := load(prev)
		if err != nil {
			t.Fatal(err)
		}
		if err := SaveIdentity(path, got, []byte(s.pass), s.kdf, true); err != nil {
			t.Fatal(err)
		}
		check(s.pass, s.pass != "")
		if prev != "" && s.pass != "" {
			if _, err := load(prev); !errors.Is(err, ErrWrongPassphrase) {
				t.Fatalf("old passphrase %q still works", prev)
			}
		}
		data, _ := os.ReadFile(path)
		if kdf, _, _ := IdentityProtection(data); s.pass != "" && kdf != s.kdf {
			t.Fatalf("settings %v, want %v", kdf, s.kdf)
		}
		prev = s.pass
	}
	if m, _ := filepath.Glob(filepath.Join(dir, ".identity.txt.tmp-*")); len(m) > 0 {
		t.Fatalf("temporary files left: %v", m)
	}

	// Through a symbolic link, the target is replaced and the link kept.
	if runtime.GOOS != "windows" {
		link := filepath.Join(dir, "link.txt")
		if err := os.Symlink(path, link); err != nil {
			t.Fatal(err)
		}
		if err := SaveIdentity(link, id, []byte("fourth"), testKDF, true); err != nil {
			t.Fatal(err)
		}
		if st, err := os.Lstat(link); err != nil || st.Mode()&os.ModeSymlink == 0 {
			t.Fatal("symbolic link was replaced")
		}
		check("fourth", true)
	}

	// Damaged files are reported, not misread.
	data, _ := os.ReadFile(path)
	if _, _, err := IdentityProtection([]byte("# nothing here\n")); err == nil {
		t.Fatal("no key reported as fine")
	}
	cut := bytes.Replace(data, []byte("CVAULT-ESK1-"), []byte("CVAULT-ESK1-AAAA"), 1)
	if _, _, err := IdentityProtection(cut); err == nil {
		t.Fatal("damaged key reported as fine")
	}
}

func TestTextKeyfile(t *testing.T) {
	data := GenerateKeyfile()
	d1, err := KeyfileDigestBytes(data)
	if err != nil {
		t.Fatal(err)
	}
	// Retyped by hand: lowercase, no dashes, different line breaks.
	retyped := strings.ToLower(strings.NewReplacer("-", "", "\n", " ").Replace(string(data)))
	retyped = strings.Replace(retyped, "cvault key 1", "CVAULT-KEY-1", 1)
	retyped = strings.Replace(retyped, "cvaultkey1", "CVAULT-KEY-1", 1)
	d2, err := KeyfileDigestBytes([]byte(retyped))
	if err != nil || !bytes.Equal(d1, d2) {
		t.Fatalf("retyped key differs: %v", err)
	}
	lines := strings.Split(string(data), "\n")
	b := []byte(lines[1])
	if b[0] == 'A' {
		b[0] = 'B'
	} else {
		b[0] = 'A'
	}
	lines[1] = string(b)
	if _, err := KeyfileDigestBytes([]byte(strings.Join(lines, "\n"))); err == nil {
		t.Fatal("typo not detected")
	}
	if _, err := KeyfileDigestBytes([]byte("short")); err == nil {
		t.Fatal("tiny keyfile accepted")
	}
}

func TestEstimate(t *testing.T) {
	if testing.Short() {
		t.Skip()
	}
	p := KDFParams{MemoryKiB: 64 << 10, Time: 2, Threads: 2}
	est := EstimateDuration(p)
	got, err := Measure(p)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("estimate %v, measured %v", est, got)
	if est <= 0 || est > 20*got+time.Second {
		t.Fatalf("estimate %v unreasonable vs %v", est, got)
	}
}

func TestCleanVaultPath(t *testing.T) {
	for in, want := range map[string]string{"": "", "/": "", "a/b/": "a/b", `a\b`: "a/b", "/x/../y": "y", "../../z": "z"} {
		got, err := CleanVaultPath(in)
		if err != nil || got != want {
			t.Errorf("%q -> %q, %v (want %q)", in, got, err, want)
		}
	}
}

// Regression: Argon2 must not wipe the caller's passphrase.
func TestPassphraseNotModified(t *testing.T) {
	vp := filepath.Join(t.TempDir(), "v.cvault")
	pass := []byte("same slice used twice")
	v, err := Create(vp, PassphraseLock(pass, testKDF), false)
	if err != nil {
		t.Fatal(err)
	}
	v.Close()
	if string(pass) != "same slice used twice" {
		t.Fatal("caller's passphrase was modified")
	}
	v, err = Open(vp, Key{Passphrase: pass})
	if err != nil {
		t.Fatal(err)
	}
	v.Close()
	if string(pass) != "same slice used twice" {
		t.Fatal("caller's passphrase was modified by Open")
	}
}

// Regression: two handles on one vault must not silently corrupt it.
func TestConcurrentHandles(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "a.bin"), pattern(200000))
	writeFile(t, filepath.Join(dir, "b.txt"), []byte("b"))
	vp := filepath.Join(dir, "v.cvault")
	v, _ := Create(vp, PassphraseLock([]byte("x"), testKDF), false)
	if _, err := v.Add([]string{filepath.Join(dir, "a.bin")}, AddOptions{}); err != nil {
		t.Fatal(err)
	}
	v.Close()
	creds := Key{Passphrase: []byte("x")}
	a, _ := Open(vp, creds)
	b, _ := Open(vp, creds)
	defer a.Close()
	defer b.Close()
	if err := a.Rekey(PassphraseLock([]byte("y"), testKDF), nil); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Add([]string{filepath.Join(dir, "b.txt")}, AddOptions{}); !errors.Is(err, ErrChanged) {
		t.Fatalf("stale handle wrote anyway: %v", err)
	}
	// The same handle can keep making changes.
	if _, err := a.Add([]string{filepath.Join(dir, "b.txt")}, AddOptions{}); err != nil {
		t.Fatal(err)
	}
	c, err := Open(vp, Key{Passphrase: []byte("y")})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if bad, _ := c.Verify(nil); len(bad) > 0 || len(c.Entries()) != 2 {
		t.Fatalf("vault damaged: %v, %d entries", bad, len(c.Entries()))
	}
}

func TestAddSymlinkedFolderAndTypeClash(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need privileges on Windows")
	}
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "real", "f.txt"), []byte("x"))
	must(t, os.Symlink(filepath.Join(dir, "real"), filepath.Join(dir, "link")))
	vp := filepath.Join(dir, "v.cvault")
	v, _ := Create(vp, PassphraseLock([]byte("x"), testKDF), false)
	defer v.Close()
	if _, err := v.Add([]string{filepath.Join(dir, "link")}, AddOptions{}); err != nil {
		t.Fatal(err)
	}
	if v.Find("link/f.txt") == nil {
		t.Fatal("symlinked folder added no files")
	}
	// A file "x" and a folder "x" from two sources must be rejected.
	writeFile(t, filepath.Join(dir, "one", "x"), []byte("file"))
	writeFile(t, filepath.Join(dir, "two", "x", "y"), []byte("in folder"))
	if _, err := v.Add([]string{filepath.Join(dir, "one", "x"), filepath.Join(dir, "two", "x")}, AddOptions{}); err == nil {
		t.Fatal("file/folder clash accepted")
	}
	if _, err := v.Add([]string{filepath.Join(dir, "two", "x"), filepath.Join(dir, "one", "x")}, AddOptions{}); err == nil {
		t.Fatal("folder/file clash accepted")
	}
}

func TestExtractLeavesExistingFoldersAlone(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip()
	}
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "src", "docs", "a.txt"), []byte("a"))
	must(t, os.Chmod(filepath.Join(dir, "src", "docs"), 0o777))
	vp := filepath.Join(dir, "v.cvault")
	v, _ := Create(vp, PassphraseLock([]byte("x"), testKDF), false)
	defer v.Close()
	if _, err := v.Add([]string{filepath.Join(dir, "src", "docs")}, AddOptions{}); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "out")
	must(t, os.MkdirAll(filepath.Join(out, "docs"), 0o700))
	if _, err := v.Extract(out, ExtractOptions{}); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(filepath.Join(out, "docs")); st.Mode().Perm() != 0o700 {
		t.Fatalf("existing folder mode changed to %v", st.Mode().Perm())
	}
}

func TestHeaderParsing(t *testing.T) {
	dir := t.TempDir()
	alice, _ := GenerateIdentity()
	bob, _ := GenerateIdentity()
	vp := filepath.Join(dir, "v.cvault")
	v, err := Create(vp, PublicKeyLock([]*Recipient{alice.Recipient(), bob.Recipient()}), false)
	if err != nil {
		t.Fatal(err)
	}
	v.Close()
	orig, _ := os.ReadFile(vp)
	if want := prefixSize + 1 + 2*stanzaSize + macSize; len(v.hdr.Raw) != want {
		t.Fatalf("header is %d bytes, want %d", len(v.hdr.Raw), want)
	}
	try := func(name string, mutate func(b []byte) []byte, want string) {
		t.Helper()
		must(t, os.WriteFile(vp, mutate(bytes.Clone(orig)), 0o600))
		_, err := Open(vp, Key{Identity: alice})
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: want error containing %q, got %v", name, want, err)
		}
	}
	// Changing bob's stanza is caught by the header MAC when alice opens it.
	try("other stanza", func(b []byte) []byte { b[prefixSize+1+stanzaSize+500] ^= 1; return b }, "tampered")
	try("other version", func(b []byte) []byte { b[8] = 2; return b }, "unsupported vault format version 2")
	try("unknown lock", func(b []byte) []byte { b[10] = 9; return b }, "unsupported lock type 9")
	try("zero recipients", func(b []byte) []byte { b[11] = 0; return b }, "malformed")
	try("more recipients than stored", func(b []byte) []byte { b[11] = 200; return b }, "malformed")
	try("not a vault", func(b []byte) []byte { return []byte("hello") }, "not a crypt-vault file")
	try("lock type changed", func(b []byte) []byte { b[10] = byte(LockPassphrase); return b }, "locked with a passphrase")
}

func TestKeyfileLeadingWhitespace(t *testing.T) {
	data := append(bytes.Repeat([]byte("\n"), 100), GenerateKeyfile()...)
	p := filepath.Join(t.TempDir(), "k")
	must(t, os.WriteFile(p, data, 0o600))
	d1, err := KeyfileDigest(p)
	if err != nil {
		t.Fatal(err)
	}
	d2, err := KeyfileDigestBytes(data)
	if err != nil || !bytes.Equal(d1, d2) {
		t.Fatal("file and in-memory keyfile parsing disagree")
	}
}
