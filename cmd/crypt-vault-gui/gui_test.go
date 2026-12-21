package main

import (
	"errors"
	"image/png"
	"math"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/test"
	"fyne.io/fyne/v2/widget"
	"github.com/ncruces/zenity"

	"github.com/dorkone/crypt-vault/vault"
)

func init() { nativeDialogs = false } // tests never open system dialogs

// TestScreens builds the UI on Fyne's software test driver and exercises the
// main flows. Set CRYPT_VAULT_SHOTS=<dir> to also save screenshots.
func TestScreens(t *testing.T) {
	a := test.NewTempApp(t)
	u := &ui{app: a, win: a.NewWindow("crypt-vault"), selected: map[string]bool{}, rows: map[fyne.CanvasObject]*row{}}
	u.lastDir = t.TempDir()
	u.build()
	u.win.Resize(fyne.NewSize(1000, 660))
	u.win.Show()

	shots := os.Getenv("CRYPT_VAULT_SHOTS")
	shot := func(name string) {
		if shots == "" {
			return
		}
		time.Sleep(300 * time.Millisecond) // let async estimates land
		f, err := os.Create(filepath.Join(shots, name+".png"))
		if err != nil {
			t.Fatal(err)
		}
		if err := png.Encode(f, u.win.Canvas().Capture()); err != nil {
			t.Error(err)
		}
		if err := f.Close(); err != nil {
			t.Error(err)
		}
	}
	shot("1-welcome")

	// Build a sample vault and show it.
	dir := t.TempDir()
	for name, data := range map[string][]byte{
		"Contracts/2026/acme-nda.pdf": make([]byte, 120000),
		"Contracts/supplier.docx":     make([]byte, 45000),
		"passwords.kdbx":              make([]byte, 9000),
		"notes.txt":                   []byte("hello"),
	} {
		p := filepath.Join(dir, "src", filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	vp := filepath.Join(dir, "team.cvault")
	v, err := vault.Create(vp, vault.PassphraseLock([]byte("test passphrase"), vault.KDFParams{MemoryKiB: vault.MinMemoryKiB, Time: 1, Threads: 1}), false)
	if err != nil {
		t.Fatal(err)
	}
	entries, _ := os.ReadDir(filepath.Join(dir, "src"))
	var srcs []string
	for _, e := range entries {
		srcs = append(srcs, filepath.Join(dir, "src", e.Name()))
	}
	if _, err := v.Add(srcs, vault.AddOptions{}); err != nil {
		t.Fatal(err)
	}
	fyne.DoAndWait(func() { u.setVault(v) })
	if len(u.items) != 3 {
		t.Fatalf("root shows %d items", len(u.items))
	}
	u.toggle("notes.txt")
	shot("2-browser")

	// Navigate into a folder and select an item.
	fyne.DoAndWait(func() { u.list.OnSelected(0) })
	if u.cwd != "Contracts" {
		t.Fatalf("cwd = %q", u.cwd)
	}
	if got := commonParent([]string{"Contracts/2026/a.pdf", "Contracts/b.docx"}); got != "Contracts" {
		t.Fatalf("commonParent = %q", got)
	}

	// Decrypt the selection to a folder and check the result.
	out := t.TempDir()
	clear(u.selected)
	u.selected["Contracts/2026"] = true
	done := make(chan struct{})
	go func() {
		for {
			if _, err := os.Stat(filepath.Join(out, "2026", "acme-nda.pdf")); err == nil {
				close(done)
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
	}()
	fyne.DoAndWait(func() { u.decrypt(out) })
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("decrypt did not produce the file")
	}
	time.Sleep(200 * time.Millisecond)

	fyne.DoAndWait(func() { u.setVault(nil) })
	u.win.Resize(fyne.NewSize(1000, 1150))
	fyne.DoAndWait(func() { u.showNewVault(nil) })
	shot("3-new-vault")

	info, _ := vault.Inspect(vp)
	w2 := a.NewWindow("unlock")
	u.win = w2
	w2.Resize(fyne.NewSize(1000, 660))
	w2.Show()
	fyne.DoAndWait(func() { u.showUnlock(vp, info) })
	shot("4-unlock")

	// Change lock on the open vault.
	v, err = vault.Open(vp, vault.Key{Passphrase: []byte("test passphrase")})
	if err != nil {
		t.Fatal(err)
	}
	w3 := a.NewWindow("rekey")
	u.win = w3
	w3.Resize(fyne.NewSize(1000, 1000))
	w3.Show()
	fyne.DoAndWait(func() { u.setVault(v); u.showRekey() })
	shot("5-change-lock")
}

// TestLockChooser checks that the chooser builds exactly the selected lock.
func TestLockChooser(t *testing.T) {
	a := test.NewTempApp(t)
	u := &ui{app: a, win: a.NewWindow("crypt-vault"), selected: map[string]bool{}, rows: map[fyne.CanvasObject]*row{}}
	dir := t.TempDir()
	kf := filepath.Join(dir, "k.key")
	if err := vault.WriteNewKeyfile(kf); err != nil {
		t.Fatal(err)
	}
	alice, _ := vault.GenerateIdentity()
	var c *lockChooser
	fyne.DoAndWait(func() {
		c = u.newLockChooser(vault.KDFParams{MemoryKiB: vault.MinMemoryKiB, Time: 1, Threads: 1}, func() string { return filepath.Join(dir, "new.key") })
	})
	try := func(choice string, set func(), want vault.LockType) {
		t.Helper()
		var l vault.Lock
		var err error
		fyne.DoAndWait(func() {
			c.choice.SetSelected(choice)
			set()
			l, err = c.lock()
		})
		if want == 0 {
			if err == nil {
				t.Errorf("%s: incomplete input accepted", choice)
			}
			return
		}
		if err != nil || l.Type != want {
			t.Errorf("%s: got %v %v", choice, l.Type, err)
		}
	}
	// Fill every field; only the selected one may be used.
	try(lockPass, func() { c.pass1.SetText("a"); c.pass2.SetText("b") }, 0)
	try(lockPass, func() { c.pass2.SetText("a") }, vault.LockPassphrase)
	try(lockKeyfile, func() {}, 0)
	try(lockKeyfile, func() { c.keyfile.SetText(kf) }, vault.LockKeyfile)
	try(lockKeys, func() {}, 0)
	try(lockKeys, func() { c.recips.entry.SetText(alice.Recipient().String() + " # alice") }, vault.LockPublicKey)
	try(lockPass, func() {}, vault.LockPassphrase)
	try(lockKeyfile, func() {}, vault.LockKeyfile)
}

// TestKeyProtection checks the private-key protection panel and screenshots
// the key dialogs.
func TestKeyProtection(t *testing.T) {
	a := test.NewTempApp(t)
	u := &ui{app: a, win: a.NewWindow("crypt-vault"), selected: map[string]bool{}, rows: map[fyne.CanvasObject]*row{}}
	u.win.Resize(fyne.NewSize(1000, 1150))
	u.win.Show()
	dir := t.TempDir()
	idPath := filepath.Join(dir, "identity.txt")
	t.Setenv("CRYPT_VAULT_IDENTITY", idPath)

	var k *keyProtection
	fyne.DoAndWait(func() { k = newKeyProtection(vault.KDFParams{MemoryKiB: vault.MinMemoryKiB, Time: 1, Threads: 1}) })
	get := func(set func()) ([]byte, vault.KDFParams, error) {
		var pw []byte
		var p vault.KDFParams
		var err error
		fyne.DoAndWait(func() { set(); pw, p, err = k.passphrase() })
		return pw, p, err
	}
	if !k.protect.Checked {
		t.Fatal("protection is off by default")
	}
	if _, _, err := get(func() {}); err == nil {
		t.Error("empty passphrase accepted")
	}
	if _, _, err := get(func() { k.pass1.SetText("one"); k.pass2.SetText("two") }); err == nil {
		t.Error("mismatched passphrases accepted")
	}
	pw, p, err := get(func() { k.pass2.SetText("one") })
	if err != nil || string(pw) != "one" || p != (vault.KDFParams{MemoryKiB: vault.MinMemoryKiB, Time: 1, Threads: 1}) {
		t.Errorf("got %q %v %v", pw, p, err)
	}
	// Unchecked: no passphrase, even though the fields are filled.
	if pw, _, err := get(func() { k.protect.SetChecked(false) }); err != nil || pw != nil {
		t.Errorf("unprotected: got %q %v", pw, err)
	}

	shots := os.Getenv("CRYPT_VAULT_SHOTS")
	shot := func(name string) {
		if shots == "" {
			return
		}
		time.Sleep(300 * time.Millisecond)
		f, err := os.Create(filepath.Join(shots, name+".png"))
		if err != nil {
			t.Fatal(err)
		}
		if err := png.Encode(f, u.win.Canvas().Capture()); err != nil {
			t.Error(err)
		}
		if err := f.Close(); err != nil {
			t.Error(err)
		}
	}
	fyne.DoAndWait(u.showKeygen)
	shot("6-keygen")

	id, _ := vault.GenerateIdentity()
	if err := vault.SaveIdentity(idPath, id, []byte("secret"), vault.KDFParams{MemoryKiB: 64 << 10, Time: 3, Threads: 2}, false); err != nil {
		t.Fatal(err)
	}
	if !keyIsProtected(idPath) || keyIsProtected(filepath.Join(dir, "missing")) {
		t.Error("keyIsProtected is wrong")
	}
	w2 := a.NewWindow("change")
	u.win = w2
	w2.Resize(fyne.NewSize(1000, 1150))
	w2.Show()
	fyne.DoAndWait(u.showKeyPassphrase)
	shot("7-key-passphrase")
}

// TestPickers checks that every picker falls back to Fyne's own dialog at
// half the window's size, centred, and how a system dialog's result is
// handled.
func TestPickers(t *testing.T) {
	a := test.NewTempApp(t)
	u := &ui{app: a, win: a.NewWindow("crypt-vault"), selected: map[string]bool{}, rows: map[fyne.CanvasObject]*row{}}
	u.lastDir = t.TempDir()
	u.win.Resize(fyne.NewSize(2000, 1400))
	u.win.Show()

	entry := widget.NewEntry()
	for _, p := range []struct {
		name string
		open func()
	}{
		{"open", u.pickOpen},
		{"add files", u.pickAddFile},
		{"add folder", u.pickAddFolder},
		{"decrypt to", u.pickDecryptTarget},
		{"new keyfile", u.generateKeyfile},
		{"browse file", u.browseFile(entry, "Choose")},
		{"browse folder", u.browseFolder(entry, "Choose")},
	} {
		fyne.DoAndWait(func() {
			p.open()
			top, ok := u.win.Canvas().Overlays().Top().(fyne.Widget)
			if !ok {
				t.Errorf("%s: no built-in picker shown", p.name)
				return
			}
			// The overlay covers the window; the dialog is its last object.
			objs := test.WidgetRenderer(top).Objects()
			d := objs[len(objs)-1]
			if s := d.Size(); math.Abs(float64(s.Width-1000)) > 2 || math.Abs(float64(s.Height-700)) > 2 {
				t.Errorf("%s: built-in picker is %v, want half the 2000x1400 window", p.name, s)
			}
			if pos, s := d.Position(), d.Size(); math.Abs(float64(pos.X+s.Width/2-1000)) > 2 || math.Abs(float64(pos.Y+s.Height/2-700)) > 2 {
				t.Errorf("%s: built-in picker at %v, size %v, isn't centred", p.name, pos, s)
			}
			u.win.Canvas().Overlays().Remove(top)
		})
	}

	// While a system dialog is open the window is covered; the pick arrives
	// once it closes.
	picked := make(chan []string, 1)
	release := make(chan struct{})
	fyne.DoAndWait(func() {
		u.runNative(func() ([]string, error) {
			<-release
			return []string{"/a", "/b"}, nil
		}, func(p []string) { picked <- p }, func() { t.Error("fell back after a pick") })
		if n := len(u.win.Canvas().Overlays().List()); n != 1 {
			t.Errorf("%d overlays while the system dialog is open, want the notice", n)
		}
	})
	close(release)
	select {
	case p := <-picked:
		if !slices.Equal(p, []string{"/a", "/b"}) {
			t.Errorf("picked %q", p)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("pick never arrived")
	}
	fyne.DoAndWait(func() {
		if n := len(u.win.Canvas().Overlays().List()); n != 0 {
			t.Errorf("%d overlays left after the system dialog closed", n)
		}
	})

	for _, c := range []struct {
		name  string
		paths []string
		err   error
		want  string
	}{
		{"pick", []string{"/a"}, nil, "pick"},
		{"empty pick", []string{""}, nil, ""},
		{"cancel", nil, zenity.ErrCanceled, ""},
		{"dialog failed", nil, errors.New("no display"), "fallback"},
	} {
		got := ""
		nativeResult(c.paths, c.err, func([]string) { got = "pick" }, func() { got = "fallback" })
		if got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}
