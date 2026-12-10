package main

import (
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/storage"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"

	"github.com/dorkone/crypt-vault/vault"
)

// ---- Argon2id settings panel ----

type kdfPanel struct {
	preset            *widget.Select
	mem, time, par    *widget.Slider
	memL, timeL, parL *widget.Label
	summary, warn     *widget.Label
	gen               int
	applying          bool
	obj               fyne.CanvasObject
}

const customPreset = "custom"

// newKDFPanel builds the panel; ramNote says who needs the memory, e.g.
// "Every computer that opens the vault needs that much free RAM."
func newKDFPanel(initial vault.KDFParams, ramNote string) *kdfPanel {
	k := &kdfPanel{}
	var names []string
	for _, p := range vault.Presets {
		names = append(names, p.Name)
	}
	names = append(names, customPreset)
	k.preset = widget.NewSelect(names, func(name string) {
		if p, ok := vault.PresetByName(name); ok {
			k.set(p)
		}
	})
	k.mem = widget.NewSlider(math.Log2(vault.MinMemoryKiB/1024), math.Log2(vault.MaxMemoryKiB/1024))
	k.mem.Step = 1
	k.time = widget.NewSlider(1, 30)
	k.time.Step = 1
	k.par = widget.NewSlider(1, vault.MaxThreads)
	k.par.Step = 1
	k.memL, k.timeL, k.parL = widget.NewLabel(""), widget.NewLabel(""), widget.NewLabel("")
	changed := func(float64) {
		if k.applying {
			return
		}
		k.matchPreset()
		k.update()
	}
	k.mem.OnChanged, k.time.OnChanged, k.par.OnChanged = changed, changed, changed
	k.summary = widget.NewLabelWithStyle("", fyne.TextAlignLeading, fyne.TextStyle{Bold: true})
	k.summary.Wrapping = fyne.TextWrapWord
	k.warn = widget.NewLabel("")
	k.warn.Importance = widget.WarningImportance
	k.warn.Wrapping = fyne.TextWrapWord
	k.warn.Hide()
	labeled := func(s *widget.Slider, l *widget.Label) fyne.CanvasObject {
		return container.NewBorder(nil, nil, nil, container.NewGridWrap(fyne.NewSize(80, l.MinSize().Height), l), s)
	}
	form := widget.NewForm(
		widget.NewFormItem("Preset", k.preset),
		&widget.FormItem{Text: "Memory cost", Widget: labeled(k.mem, k.memL)},
		&widget.FormItem{Text: "Time cost", Widget: labeled(k.time, k.timeL)},
		&widget.FormItem{Text: "Parallelism", Widget: labeled(k.par, k.parL)},
	)
	help := widget.NewLabel("More memory and time make each passphrase guess slower and costlier for an attacker, " +
		"and make unlocking slower for you. " + ramNote)
	help.Wrapping = fyne.TextWrapWord
	help.Importance = widget.LowImportance
	k.obj = container.NewVBox(k.summary, k.warn, form, help)
	k.set(initial)
	k.matchPreset()
	return k
}

func (k *kdfPanel) set(p vault.KDFParams) {
	k.applying = true
	k.mem.SetValue(math.Round(math.Log2(float64(p.MemoryKiB) / 1024)))
	k.time.SetValue(float64(p.Time))
	k.par.SetValue(float64(p.Threads))
	k.applying = false
	k.update()
}

func (k *kdfPanel) matchPreset() {
	cur := k.Params()
	name := customPreset
	for _, p := range vault.Presets {
		if p.Params == cur {
			name = p.Name
		}
	}
	if k.preset.Selected != name {
		k.preset.Selected = name
		k.preset.Refresh()
	}
}

func (k *kdfPanel) Params() vault.KDFParams {
	return vault.KDFParams{
		MemoryKiB: uint32(math.Exp2(k.mem.Value)) * 1024,
		Time:      uint32(k.time.Value),
		Threads:   uint8(k.par.Value),
	}
}

func (k *kdfPanel) update() {
	p := k.Params()
	k.memL.SetText(vault.FormatBytes(int64(p.MemoryKiB) << 10))
	k.timeL.SetText(fmt.Sprint(p.Time))
	k.parL.SetText(fmt.Sprint(p.Threads))
	k.gen++
	gen := k.gen
	k.summary.SetText("Estimating unlock time…")
	go func() {
		s := vault.Summarize(p) // first call per thread count benchmarks briefly
		fyne.Do(func() {
			if gen != k.gen {
				return
			}
			k.summary.SetText(fmt.Sprintf("Estimated unlock time on this computer: ~%s   ·   RAM needed to open: %s",
				vault.FormatDuration(s.Estimate), vault.FormatBytes(int64(p.MemoryKiB)<<10)))
			if s.MemoryWarning != "" {
				k.warn.SetText("⚠ " + s.MemoryWarning)
				k.warn.Show()
			} else {
				k.warn.Hide()
			}
		})
	}()
}

// ---- shared helpers ----

func passStrength(pw string) string {
	n := utf8.RuneCountInString(pw)
	switch {
	case n == 0:
		return ""
	case n < 12:
		return fmt.Sprintf("Weak: %d characters. Use 4+ random words or 14+ random characters.", n)
	case n < 16:
		return "OK. Longer is stronger."
	}
	return "Good length."
}

func (u *ui) browseFile(target *widget.Entry, confirm string) func() {
	return func() {
		d := dialog.NewFileOpen(func(r fyne.URIReadCloser, err error) {
			if err != nil || r == nil {
				return
			}
			target.SetText(r.URI().Path())
			u.lastDir = filepath.Dir(r.URI().Path())
			_ = r.Close() // only the path is used
		}, u.win)
		if confirm != "" {
			d.SetConfirmText(confirm)
		}
		u.setLocation(d)
		d.Show()
	}
}

func (u *ui) browseFolder(target *widget.Entry) func() {
	return func() {
		d := dialog.NewFolderOpen(func(l fyne.ListableURI, err error) {
			if err != nil || l == nil {
				return
			}
			target.SetText(l.Path())
			u.lastDir = l.Path()
		}, u.win)
		if l, err := storage.ListerForURI(storage.NewFileURI(target.Text)); err == nil {
			d.SetLocation(l)
		}
		d.Show()
	}
}

func withButton(e fyne.CanvasObject, buttons ...fyne.CanvasObject) fyne.CanvasObject {
	return container.NewBorder(nil, nil, nil, container.NewHBox(buttons...), e)
}

// recipientsEditor is a text box for public keys with a live fingerprint list.
type recipientsEditor struct {
	entry *widget.Entry
	info  *widget.Label
	obj   fyne.CanvasObject
}

func (u *ui) newRecipientsEditor() *recipientsEditor {
	r := &recipientsEditor{entry: widget.NewMultiLineEntry(), info: widget.NewLabel("")}
	r.entry.SetPlaceHolder("Paste public keys (cvault-pk1-…), one per line. Text after # is a comment.")
	r.entry.Wrapping = fyne.TextWrapBreak
	r.entry.SetMinRowsVisible(3)
	r.info.Wrapping = fyne.TextWrapWord
	r.entry.OnChanged = func(string) { r.describe() }
	load := widget.NewButtonWithIcon("Load .pub file…", theme.FolderOpenIcon(), func() {
		d := dialog.NewFileOpen(func(rc fyne.URIReadCloser, err error) {
			if err != nil || rc == nil {
				return
			}
			p := rc.URI().Path()
			_ = rc.Close() // only the path is used
			keys, err := recipientsFromFile(p)
			if err != nil {
				dialog.ShowError(err, u.win)
				return
			}
			r.add(keys, filepath.Base(p))
		}, u.win)
		u.setLocation(d)
		d.Show()
	})
	buttons := []fyne.CanvasObject{load}
	if data, err := os.ReadFile(vault.DefaultIdentityPath()); err == nil {
		if me, err := vault.RecipientFromIdentityFile(data); err == nil {
			buttons = append(buttons, widget.NewButtonWithIcon("Add my key", theme.AccountIcon(), func() {
				r.add([]*vault.Recipient{me}, "me")
			}))
		}
	}
	r.obj = container.NewVBox(r.entry, withButton(r.info, buttons...))
	r.describe()
	return r
}

// add appends keys that aren't listed yet, each with a comment.
func (r *recipientsEditor) add(keys []*vault.Recipient, comment string) {
	text := strings.TrimSpace(r.entry.Text)
	for _, k := range keys {
		if !strings.Contains(text, k.String()) {
			text += "\n" + k.String() + "  # " + comment
		}
	}
	r.entry.SetText(strings.TrimSpace(text))
}

func (r *recipientsEditor) parse() ([]*vault.Recipient, error) {
	return vault.ParseRecipients(r.entry.Text)
}

func (r *recipientsEditor) describe() {
	keys, err := r.parse()
	switch {
	case err != nil:
		r.info.SetText("⚠ " + err.Error())
	case len(keys) == 0:
		r.info.SetText("No public keys yet.")
	default:
		var fps []string
		for _, k := range keys {
			fps = append(fps, k.Fingerprint())
		}
		r.info.SetText(fmt.Sprintf("%d key(s). Fingerprints (confirm with each person): %s", len(keys), strings.Join(fps, ", ")))
	}
}

// recipientsFromFile reads a .pub/recipients file, or an identity file
// (only its public key is used).
func recipientsFromFile(p string) ([]*vault.Recipient, error) {
	data, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	if strings.Contains(string(data), "CVAULT-SK1-") || strings.Contains(string(data), "CVAULT-ESK1-") {
		r, err := vault.RecipientFromIdentityFile(data)
		if err != nil {
			return nil, err
		}
		return []*vault.Recipient{r}, nil
	}
	keys, err := vault.ParseRecipients(string(data))
	if err == nil && len(keys) == 0 {
		err = errors.New("no public keys in " + filepath.Base(p))
	}
	return keys, err
}

func newPasswordPair() (a, b *widget.Entry, hint *widget.Label) {
	a, b = widget.NewPasswordEntry(), widget.NewPasswordEntry()
	hint = widget.NewLabel("")
	hint.Wrapping = fyne.TextWrapWord
	a.OnChanged = func(s string) { hint.SetText(passStrength(s)) }
	return
}

func checkPasswordPair(a, b *widget.Entry) error {
	if a.Text == "" {
		return errors.New("enter a passphrase")
	}
	if a.Text != b.Text {
		return errors.New("the passphrases don't match")
	}
	return nil
}

func (u *ui) confirmWeak(pw string, next func()) {
	if utf8.RuneCountInString(pw) >= 12 {
		next()
		return
	}
	dialog.ShowConfirm("Weak passphrase", passStrength(pw)+"\n\nUse it anyway?", func(ok bool) {
		if ok {
			next()
		}
	}, u.win)
}

func scroll(obj fyne.CanvasObject, w, h float32) fyne.CanvasObject {
	s := container.NewVScroll(container.NewPadded(obj))
	s.SetMinSize(fyne.NewSize(w, h))
	return s
}

// ---- choosing a lock (new vault, change lock) ----

const (
	lockPass    = "Passphrase"
	lockKeyfile = "Keyfile"
	lockKeys    = "Public keys"
)

func choiceFor(t vault.LockType) string {
	switch t {
	case vault.LockKeyfile:
		return lockKeyfile
	case vault.LockPublicKey:
		return lockKeys
	}
	return lockPass
}

// lockChooser picks exactly one lock: a passphrase, a keyfile, or public keys.
type lockChooser struct {
	choice       *widget.RadioGroup
	pass1, pass2 *widget.Entry
	kdf          *kdfPanel
	keyfile      *widget.Entry
	recips       *recipientsEditor
	obj          fyne.CanvasObject
}

// newLockChooser builds the chooser. newKeyfilePath suggests where the
// keyfile "New…" button saves.
func (u *ui) newLockChooser(initial vault.KDFParams, newKeyfilePath func() string) *lockChooser {
	c := &lockChooser{}
	var hint *widget.Label
	c.pass1, c.pass2, hint = newPasswordPair()
	c.kdf = newKDFPanel(initial, "Every computer that opens the vault needs that much free RAM.")
	passBox := container.NewVBox(widget.NewForm(
		widget.NewFormItem("Passphrase", c.pass1),
		widget.NewFormItem("Repeat", c.pass2),
	), hint, widget.NewCard("", "Passphrase hardening (Argon2id)", c.kdf.obj))

	c.keyfile = widget.NewEntry()
	c.keyfile.SetPlaceHolder("path to a keyfile")
	genKey := widget.NewButtonWithIcon("New…", theme.DocumentCreateIcon(), func() {
		p := uniquePath(newKeyfilePath())
		if err := vault.WriteNewKeyfile(p); err != nil {
			dialog.ShowError(err, u.win)
			return
		}
		c.keyfile.SetText(p)
		dialog.ShowInformation("Keyfile created", "Saved to:\n"+p+
			"\n\nMake a backup copy somewhere safe (USB stick, password manager, or print it),\n"+
			"and don't keep it next to the vault. Without the keyfile the vault cannot be opened.", u.win)
	})
	keyBox := withButton(c.keyfile, widget.NewButton("Browse…", u.browseFile(c.keyfile, "Use")), genKey)

	c.recips = u.newRecipientsEditor()

	note := widget.NewLabel("")
	note.Wrapping = fyne.TextWrapWord
	note.Importance = widget.LowImportance
	boxes := map[string]fyne.CanvasObject{lockPass: passBox, lockKeyfile: keyBox, lockKeys: c.recips.obj}
	notes := map[string]string{
		lockPass:    "Anyone with the passphrase can open the vault. Argon2id makes every guess slow.",
		lockKeyfile: "Anyone with the keyfile can open the vault. Keep a backup copy: without the keyfile the vault cannot be opened.",
		lockKeys: "Each listed person opens the vault with their own private key; no secret is shared. " +
			"Post-quantum (ML-KEM-768 + X25519). Add your own key if you want to open it too.",
	}
	c.choice = widget.NewRadioGroup([]string{lockPass, lockKeyfile, lockKeys}, func(sel string) {
		for k, b := range boxes {
			if k == sel {
				b.Show()
			} else {
				b.Hide()
			}
		}
		note.SetText(notes[sel])
	})
	c.choice.Horizontal = true
	c.choice.Required = true
	c.obj = container.NewVBox(c.choice, note, passBox, keyBox, c.recips.obj)
	c.choice.SetSelected(lockPass)
	return c
}

// lock checks the inputs and builds the chosen lock.
func (c *lockChooser) lock() (vault.Lock, error) {
	switch c.choice.Selected {
	case lockPass:
		if err := checkPasswordPair(c.pass1, c.pass2); err != nil {
			return vault.Lock{}, err
		}
		p := c.kdf.Params()
		if err := p.Validate(); err != nil {
			return vault.Lock{}, err
		}
		return vault.PassphraseLock([]byte(c.pass1.Text), p), nil
	case lockKeyfile:
		if strings.TrimSpace(c.keyfile.Text) == "" {
			return vault.Lock{}, errors.New("choose a keyfile, or click New… to make one")
		}
		digest, err := vault.KeyfileDigest(c.keyfile.Text)
		if err != nil {
			return vault.Lock{}, fmt.Errorf("keyfile: %w", err)
		}
		return vault.KeyfileLock(digest), nil
	case lockKeys:
		keys, err := c.recips.parse()
		if err != nil {
			return vault.Lock{}, err
		}
		if len(keys) == 0 {
			return vault.Lock{}, errors.New("add at least one public key")
		}
		return vault.PublicKeyLock(keys), nil
	}
	return vault.Lock{}, errors.New("choose how to lock the vault")
}

// confirm asks about a weak passphrase (when that is the choice), then runs next.
func (c *lockChooser) confirm(u *ui, next func()) {
	if c.choice.Selected == lockPass {
		u.confirmWeak(c.pass1.Text, next)
		return
	}
	next()
}

// ---- new vault ----

func (u *ui) showNewVault(files []string) {
	folder := widget.NewEntry()
	folder.SetText(u.lastDir)
	if len(files) > 0 {
		folder.SetText(filepath.Dir(files[0]))
	}
	name := widget.NewEntry()
	name.SetText("vault")
	if len(files) == 1 {
		name.SetText(strings.TrimSuffix(filepath.Base(files[0]), filepath.Ext(files[0])))
	}
	lc := u.newLockChooser(vault.DefaultKDF(), func() string {
		return filepath.Join(folder.Text, strings.TrimSpace(name.Text)+".key")
	})

	fileNote := widget.NewLabel("")
	if len(files) > 0 {
		fileNote.SetText(fmt.Sprintf("%d dropped item(s) will be added.", len(files)))
	} else {
		fileNote.Hide()
	}
	content := container.NewVBox(
		widget.NewForm(
			widget.NewFormItem("Save in", withButton(folder, widget.NewButton("Browse…", u.browseFolder(folder)))),
			widget.NewFormItem("Name", withButton(name, widget.NewLabel(".cvault"))),
		),
		fileNote,
		widget.NewLabelWithStyle("Lock the vault with", fyne.TextAlignLeading, fyne.TextStyle{Bold: true}),
		lc.obj,
	)
	var d *dialog.CustomDialog
	create := widget.NewButtonWithIcon("Create vault", theme.ConfirmIcon(), func() {
		n := strings.TrimSpace(name.Text)
		if n == "" || strings.ContainsAny(n, `/\`) {
			dialog.ShowError(errors.New("enter a file name"), u.win)
			return
		}
		if filepath.Ext(n) != ".cvault" {
			n += ".cvault"
		}
		target := filepath.Join(folder.Text, n)
		if _, err := os.Stat(target); err == nil {
			dialog.ShowError(fmt.Errorf("%s already exists; choose another name", target), u.win)
			return
		}
		if st, err := os.Stat(folder.Text); err != nil || !st.IsDir() {
			dialog.ShowError(errors.New("the folder doesn't exist"), u.win)
			return
		}
		lock, err := lc.lock()
		if err != nil {
			dialog.ShowError(err, u.win)
			return
		}
		lc.confirm(u, func() {
			d.Hide()
			u.lastDir = folder.Text
			var v *vault.Vault
			u.runTask("Creating vault", "~Deriving keys and creating "+n+"…", func(progress vault.ProgressFunc) error {
				var err error
				if v, err = vault.Create(target, lock, false); err != nil {
					return err
				}
				if len(files) > 0 {
					_, err = v.Add(files, vault.AddOptions{Progress: progress})
				}
				return err
			}, func(err error) {
				if v != nil {
					u.setVault(v)
				}
				if err != nil {
					dialog.ShowError(err, u.win)
				}
			})
		})
	})
	create.Importance = widget.HighImportance
	d = dialog.NewCustomWithoutButtons("New vault", scroll(content, 640, 520), u.win)
	d.SetButtons([]fyne.CanvasObject{widget.NewButton("Cancel", func() { d.Hide() }), create})
	d.Show()
}

func uniquePath(p string) string {
	if _, err := os.Stat(p); err != nil {
		return p
	}
	ext := filepath.Ext(p)
	base := strings.TrimSuffix(p, ext)
	for i := 2; ; i++ {
		c := fmt.Sprintf("%s-%d%s", base, i, ext)
		if _, err := os.Stat(c); err != nil {
			return c
		}
	}
}

// ---- unlock ----

func (u *ui) showUnlock(path string, info *vault.Info) {
	lock := info.Lock
	pass := widget.NewPasswordEntry()
	keyfile := widget.NewEntry()
	keyfile.SetPlaceHolder("the vault's keyfile")
	ident := widget.NewEntry()
	ident.SetPlaceHolder("your private key file (identity)")
	idPass := widget.NewPasswordEntry()
	idPass.SetPlaceHolder("passphrase protecting your private key")

	form := widget.NewForm()
	switch lock.Type {
	case vault.LockPassphrase:
		form.Append("Passphrase", pass)
	case vault.LockKeyfile:
		form.Append("Keyfile", withButton(keyfile, widget.NewButton("Browse…", u.browseFile(keyfile, "Use"))))
	case vault.LockPublicKey:
		form.Append("Private key", withButton(ident, widget.NewButton("Browse…", u.browseFile(ident, "Use"))))
		form.Append("Key passphrase", idPass)
		ident.OnChanged = func(string) {
			if keyIsProtected(ident.Text) {
				idPass.Enable()
			} else {
				idPass.Disable()
			}
		}
		if def := vault.DefaultIdentityPath(); def != "" {
			if _, err := os.Stat(def); err == nil {
				ident.SetText(def)
			}
		}
		ident.OnChanged("")
	}
	msg := widget.NewLabel("Locked with " + lock.String() + ".")
	msg.Wrapping = fyne.TextWrapWord
	content := container.NewVBox(msg, form)

	var d *dialog.CustomDialog
	submit := func() {
		var k vault.Key
		label := "~Unlocking…"
		idPath, idPw := ident.Text, idPass.Text
		switch lock.Type {
		case vault.LockPassphrase:
			if pass.Text == "" {
				dialog.ShowError(errors.New("enter the passphrase"), u.win)
				return
			}
			k.Passphrase = []byte(pass.Text)
			label = fmt.Sprintf("~Unlocking (%s)…", lock.KDF)
		case vault.LockKeyfile:
			if keyfile.Text == "" {
				dialog.ShowError(errors.New("choose the keyfile"), u.win)
				return
			}
			digest, err := vault.KeyfileDigest(keyfile.Text)
			if err != nil {
				dialog.ShowError(fmt.Errorf("keyfile: %w", err), u.win)
				return
			}
			k.Keyfile = digest
		case vault.LockPublicKey:
			if idPath == "" {
				dialog.ShowError(errors.New("choose your private key file"), u.win)
				return
			}
		}
		d.Hide()
		var v *vault.Vault
		u.runTask("Opening "+filepath.Base(path), label, func(vault.ProgressFunc) error {
			if lock.Type == vault.LockPublicKey {
				id, err := vault.LoadIdentity(idPath, func() ([]byte, error) {
					if idPw == "" {
						return nil, errors.New("your private key is passphrase-protected; enter its passphrase")
					}
					return []byte(idPw), nil
				})
				if err != nil {
					return err
				}
				k.Identity = id
			}
			var err error
			v, err = vault.Open(path, k)
			clear(k.Passphrase)
			return err
		}, func(err error) {
			if err != nil {
				dialog.ShowCustomConfirm("Could not open vault", "Try again", "Cancel", widget.NewLabel(err.Error()), func(retry bool) {
					if retry {
						d.Show()
					}
				}, u.win)
				return
			}
			u.lastDir = filepath.Dir(path)
			u.setVault(v)
		})
	}
	pass.OnSubmitted = func(string) { submit() }
	keyfile.OnSubmitted = func(string) { submit() }
	idPass.OnSubmitted = func(string) { submit() }
	unlock := widget.NewButtonWithIcon("Unlock", theme.ConfirmIcon(), submit)
	unlock.Importance = widget.HighImportance
	d = dialog.NewCustomWithoutButtons("Unlock "+filepath.Base(path), container.NewGridWrap(fyne.NewSize(560, content.MinSize().Height), content), u.win)
	d.SetButtons([]fyne.CanvasObject{widget.NewButton("Cancel", func() { d.Hide() }), unlock})
	d.Show()
	if lock.Type == vault.LockPassphrase {
		u.win.Canvas().Focus(pass)
	}
}

// ---- change lock ----

func (u *ui) showRekey() {
	if u.v == nil {
		return
	}
	v := u.v
	cur := v.LockInfo()
	base := vault.DefaultKDF()
	if cur.Type == vault.LockPassphrase {
		base = cur.KDF
	}
	lc := u.newLockChooser(base, func() string {
		return strings.TrimSuffix(v.Path(), filepath.Ext(v.Path())) + ".key"
	})
	lc.choice.SetSelected(choiceFor(cur.Type))
	intro := widget.NewLabel("Currently locked with " + cur.String() + ".\n\n" +
		"Choose the new lock. Everything in the vault is re-encrypted under a new master key, so the old " +
		"passphrase, keyfile or private keys will no longer open this file. Copies of the vault made earlier keep their old lock.")
	intro.Wrapping = fyne.TextWrapWord
	content := container.NewVBox(intro, widget.NewSeparator(), lc.obj)
	var d *dialog.CustomDialog
	apply := widget.NewButtonWithIcon("Re-encrypt", theme.ConfirmIcon(), func() {
		lock, err := lc.lock()
		if err != nil {
			dialog.ShowError(err, u.win)
			return
		}
		lc.confirm(u, func() {
			d.Hide()
			u.runTask("Changing lock", "Re-encrypting…", func(p vault.ProgressFunc) error {
				return v.Rekey(lock, p)
			}, func(err error) {
				if err != nil {
					dialog.ShowError(err, u.win)
					return
				}
				dialog.ShowInformation("Lock changed", "Now locked with "+v.LockInfo().String()+".", u.win)
			})
		})
	})
	apply.Importance = widget.HighImportance
	d = dialog.NewCustomWithoutButtons("Change lock: "+filepath.Base(v.Path()), scroll(content, 640, 520), u.win)
	d.SetButtons([]fyne.CanvasObject{widget.NewButton("Cancel", func() { d.Hide() }), apply})
	d.Show()
}

// ---- identities and keyfiles ----

// noPassphraseWarning is shown whenever a private key is about to be stored
// without a passphrase (the command line prints the same).
const noPassphraseWarning = "Without a passphrase, anyone who can read the private key file can open " +
	"every vault sent to you. Only do this if it is on an encrypted disk."

// keyProtection chooses how a private key is protected on disk: a passphrase
// with Argon2id settings (the default), or none.
type keyProtection struct {
	protect      *widget.Check
	pass1, pass2 *widget.Entry
	kdf          *kdfPanel
	obj          fyne.CanvasObject
}

func newKeyProtection(initial vault.KDFParams) *keyProtection {
	k := &keyProtection{}
	var hint *widget.Label
	k.pass1, k.pass2, hint = newPasswordPair()
	k.kdf = newKDFPanel(initial, "Every computer that uses the key needs that much free RAM.")
	passBox := container.NewVBox(widget.NewForm(
		widget.NewFormItem("Key passphrase", k.pass1),
		widget.NewFormItem("Repeat", k.pass2),
	), hint, widget.NewCard("", "Passphrase hardening (Argon2id)", k.kdf.obj))
	warn := widget.NewLabel("⚠ " + noPassphraseWarning)
	warn.Importance = widget.WarningImportance
	warn.Wrapping = fyne.TextWrapWord
	show := func(on bool) {
		if on {
			passBox.Show()
			warn.Hide()
		} else {
			passBox.Hide()
			warn.Show()
		}
	}
	k.protect = widget.NewCheck("Protect the private key with a passphrase (asked each time it is used)", show)
	k.protect.SetChecked(true)
	show(true)
	k.obj = container.NewVBox(k.protect, passBox, warn)
	return k
}

// passphrase checks the inputs and returns the new passphrase (nil for none)
// with its Argon2id settings.
func (k *keyProtection) passphrase() ([]byte, vault.KDFParams, error) {
	if !k.protect.Checked {
		return nil, vault.KDFParams{}, nil
	}
	if err := checkPasswordPair(k.pass1, k.pass2); err != nil {
		return nil, vault.KDFParams{}, err
	}
	p := k.kdf.Params()
	if err := p.Validate(); err != nil {
		return nil, p, err
	}
	return []byte(k.pass1.Text), p, nil
}

// confirm asks about a weak passphrase, or about having none, then runs next.
func (k *keyProtection) confirm(u *ui, next func()) {
	if k.protect.Checked {
		u.confirmWeak(k.pass1.Text, next)
		return
	}
	dialog.ShowConfirm("No passphrase", noPassphraseWarning+"\n\nStore the private key without a passphrase?", func(ok bool) {
		if ok {
			next()
		}
	}, u.win)
}

// keyIsProtected reports whether the identity file at path has a passphrase.
func keyIsProtected(path string) bool {
	data, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	_, protected, err := vault.IdentityProtection(data)
	return err == nil && protected
}

func (u *ui) showKeygen() {
	def := vault.DefaultIdentityPath()
	if def == "" {
		dialog.ShowError(errors.New("no settings folder was found for your private key"), u.win)
		return
	}
	if _, err := os.Stat(def); err == nil {
		dialog.ShowConfirm("Key pair exists", "You already have a key pair at\n"+def+"\n\nShow its public key instead?", func(ok bool) {
			if ok {
				u.showMyKey()
			}
		}, u.win)
		return
	}
	fast, _ := vault.PresetByName("fast")
	kp := newKeyProtection(fast)
	info := widget.NewLabel("Creates a post-quantum key pair. People who send you vaults encrypt them to your PUBLIC key; " +
		"only your private key, saved at the location below, can open them.")
	info.Wrapping = fyne.TextWrapWord
	loc := widget.NewLabel(def)
	loc.Wrapping = fyne.TextWrapBreak
	content := container.NewVBox(info, widget.NewForm(widget.NewFormItem("Saved to", loc)), kp.obj)
	var d *dialog.CustomDialog
	gen := widget.NewButtonWithIcon("Generate", theme.ConfirmIcon(), func() {
		pw, p, err := kp.passphrase()
		if err != nil {
			dialog.ShowError(err, u.win)
			return
		}
		kp.confirm(u, func() {
			d.Hide()
			var pub *vault.Recipient
			u.runTask("Generating key pair", "~Generating and saving your key…", func(vault.ProgressFunc) error {
				defer clear(pw)
				id, err := vault.GenerateIdentity()
				if err != nil {
					return err
				}
				if err := os.MkdirAll(filepath.Dir(def), 0o700); err != nil {
					return err
				}
				if err := vault.SaveIdentity(def, id, pw, p, false); err != nil {
					return err
				}
				pub = id.Recipient()
				return os.WriteFile(vault.PublicKeyPath(def), vault.PublicKeyFile(pub), 0o644)
			}, func(err error) {
				if err != nil {
					dialog.ShowError(err, u.win)
					return
				}
				u.showPublicKey(pub, "Back up your private key file ("+def+"). Without it, vaults sent to you cannot be opened.")
			})
		})
	})
	gen.Importance = widget.HighImportance
	d = dialog.NewCustomWithoutButtons("Generate my key pair", scroll(content, 640, 560), u.win)
	d.SetButtons([]fyne.CanvasObject{widget.NewButton("Cancel", func() { d.Hide() }), gen})
	d.Show()
}

// showKeyPassphrase changes, adds or removes the passphrase of a private key.
// The key itself stays the same.
func (u *ui) showKeyPassphrase() {
	ident := widget.NewEntry()
	ident.SetPlaceHolder("your private key file (identity)")
	current := widget.NewPasswordEntry()
	current.SetPlaceHolder("the passphrase it has now")
	status := widget.NewLabel("")
	status.Wrapping = fyne.TextWrapWord
	fast, _ := vault.PresetByName("fast")
	kp := newKeyProtection(fast)
	protected := false
	ident.OnChanged = func(string) {
		protected = false
		current.Disable()
		data, err := os.ReadFile(ident.Text)
		if err != nil {
			status.SetText("Choose your private key file.")
			return
		}
		kdf, prot, err := vault.IdentityProtection(data)
		switch {
		case err != nil:
			status.SetText("⚠ " + err.Error())
		case prot:
			protected = true
			current.Enable()
			kp.kdf.set(kdf)
			kp.kdf.matchPreset()
			status.SetText("Now protected with a passphrase (" + kdf.String() + ").")
		default:
			status.SetText("Now stored without a passphrase.")
		}
	}
	if def := vault.DefaultIdentityPath(); def != "" {
		if _, err := os.Stat(def); err == nil {
			ident.SetText(def)
		}
	}
	ident.OnChanged("")

	intro := widget.NewLabel("The key itself stays the same, so your public key and the vaults sent to you are unaffected. " +
		"Copies of the old key file keep the old passphrase (or none).")
	intro.Wrapping = fyne.TextWrapWord
	content := container.NewVBox(intro, widget.NewForm(
		widget.NewFormItem("Private key", withButton(ident, widget.NewButton("Browse…", u.browseFile(ident, "Use")))),
		widget.NewFormItem("", status),
		widget.NewFormItem("Current passphrase", current),
	), widget.NewSeparator(), widget.NewLabelWithStyle("New protection", fyne.TextAlignLeading, fyne.TextStyle{Bold: true}), kp.obj)

	var d *dialog.CustomDialog
	save := widget.NewButtonWithIcon("Save", theme.ConfirmIcon(), func() {
		path, cur := ident.Text, current.Text
		if path == "" {
			dialog.ShowError(errors.New("choose your private key file"), u.win)
			return
		}
		if protected && cur == "" {
			dialog.ShowError(errors.New("enter the passphrase the key has now"), u.win)
			return
		}
		if !protected && !kp.protect.Checked {
			dialog.ShowError(errors.New("this key already has no passphrase"), u.win)
			return
		}
		pw, p, err := kp.passphrase()
		if err != nil {
			dialog.ShowError(err, u.win)
			return
		}
		wasProtected := protected
		kp.confirm(u, func() {
			d.Hide()
			u.runTask("Changing key passphrase", "~Checking the current passphrase and saving the key…", func(vault.ProgressFunc) error {
				defer clear(pw)
				id, err := vault.LoadIdentity(path, func() ([]byte, error) { return []byte(cur), nil })
				if err != nil {
					return err
				}
				return vault.SaveIdentity(path, id, pw, p, true)
			}, func(err error) {
				if err != nil {
					dialog.ShowCustomConfirm("Could not change the passphrase", "Try again", "Cancel", widget.NewLabel(err.Error()), func(retry bool) {
						if retry {
							d.Show()
						}
					}, u.win)
					return
				}
				msg := "The private key is now protected with the new passphrase."
				switch {
				case pw == nil:
					msg = "The private key is now stored without a passphrase."
				case !wasProtected:
					msg = "The private key is now protected with a passphrase. Delete any unprotected copies of the old file."
				}
				dialog.ShowInformation("Key passphrase changed", msg, u.win)
			})
		})
	})
	save.Importance = widget.HighImportance
	d = dialog.NewCustomWithoutButtons("Change key passphrase", scroll(content, 640, 600), u.win)
	d.SetButtons([]fyne.CanvasObject{widget.NewButton("Cancel", func() { d.Hide() }), save})
	d.Show()
}

func (u *ui) showMyKey() {
	def := vault.DefaultIdentityPath()
	data, err := os.ReadFile(def)
	if err != nil {
		dialog.ShowConfirm("No key pair yet", "You don't have a key pair yet. Generate one now?", func(ok bool) {
			if ok {
				u.showKeygen()
			}
		}, u.win)
		return
	}
	r, err := vault.RecipientFromIdentityFile(data)
	if err != nil {
		dialog.ShowError(err, u.win)
		return
	}
	prot := "stored without a passphrase"
	if keyIsProtected(def) {
		prot = "protected with a passphrase"
	}
	u.showPublicKey(r, "Private key: "+def+" ("+prot+"). Keys → Change key passphrase… changes that.")
}

func (u *ui) showPublicKey(r *vault.Recipient, note string) {
	key := widget.NewMultiLineEntry()
	key.SetText(r.String())
	key.Wrapping = fyne.TextWrapBreak
	key.SetMinRowsVisible(5)
	fp := widget.NewLabelWithStyle("Fingerprint: "+r.Fingerprint(), fyne.TextAlignLeading, fyne.TextStyle{Monospace: true, Bold: true})
	n := widget.NewLabel("Share this public key with people who will send you vaults. When you receive someone's key online, read the fingerprints to each other over a call before trusting it.\n\n" + note)
	n.Wrapping = fyne.TextWrapWord
	copyBtn := widget.NewButtonWithIcon("Copy public key", theme.ContentCopyIcon(), func() {
		u.app.Clipboard().SetContent(r.String())
	})
	content := container.NewVBox(fp, key, copyBtn, n)
	dialog.ShowCustom("My public key", "Close", container.NewGridWrap(fyne.NewSize(600, content.MinSize().Height+60), content), u.win)
}

func (u *ui) generateKeyfile() {
	d := dialog.NewFolderOpen(func(l fyne.ListableURI, err error) {
		if err != nil || l == nil {
			return
		}
		p := uniquePath(filepath.Join(l.Path(), "crypt-vault.key"))
		if err := vault.WriteNewKeyfile(p); err != nil {
			dialog.ShowError(err, u.win)
			return
		}
		dialog.ShowInformation("Keyfile created", "Saved to:\n"+p+
			"\n\nIt holds 256 random bits in printable form, so a backup can be printed and\n"+
			"typed back in later (case, spaces and dashes don't matter).\n"+
			"Use it when creating a vault (Lock: Keyfile) or under Vault → Change lock.", u.win)
	}, u.win)
	d.SetConfirmText("Save here")
	u.setLocation(d)
	d.Show()
}
