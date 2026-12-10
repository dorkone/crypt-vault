// Command crypt-vault-gui is a desktop interface for crypt-vault vaults.
package main

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/app"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/layout"
	"fyne.io/fyne/v2/storage"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"

	"github.com/dorkone/crypt-vault/assets"
	"github.com/dorkone/crypt-vault/vault"
)

const appName = "Crypt Vault"

// version is shown in the title bar and About box. The Makefile replaces it
// at build time with the git tag (-ldflags "-X main.version=..."); a plain
// "go build" leaves it as "dev".
var version = "dev"

type row struct {
	check *widget.Check
	icon  *widget.Icon
	name  *widget.Label
	size  *widget.Label
	date  *widget.Label
}

type ui struct {
	app fyne.App
	win fyne.Window

	v        *vault.Vault
	cwd      string
	items    []*vault.Entry
	selected map[string]bool
	lastDir  string // last folder used in a file dialog

	list      *widget.List
	rows      map[fyne.CanvasObject]*row
	title     *widget.Label
	pathLabel *widget.Label
	status    *widget.Label
	filter    *widget.Entry
	selectAll *widget.Check
	upBtn     *widget.Button
	vaultOnly []fyne.Disableable
	body      *fyne.Container
	welcome   fyne.CanvasObject
	browser   fyne.CanvasObject
	busy      bool
}

func main() {
	a := app.NewWithID("io.cryptvault.app")
	a.SetIcon(fyne.NewStaticResource("crypt-vault.png", assets.IconPNG))
	u := &ui{app: a, win: a.NewWindow(appName + " " + version), selected: map[string]bool{}, rows: map[fyne.CanvasObject]*row{}}
	u.lastDir, _ = os.UserHomeDir()
	u.build()
	u.win.Resize(fyne.NewSize(1000, 660))
	u.win.SetMaster()
	u.win.SetCloseIntercept(func() {
		u.closeVault()
		u.win.Close()
	})
	if len(os.Args) > 1 { // "Open with" / drag onto the executable
		p := os.Args[1]
		fyne.Do(func() { u.openPath(p) })
	}
	u.win.ShowAndRun()
}

func (u *ui) build() {
	btn := func(label string, icon fyne.Resource, fn func(), vaultOnly bool) *widget.Button {
		b := widget.NewButtonWithIcon(label, icon, fn)
		if vaultOnly {
			u.vaultOnly = append(u.vaultOnly, b)
		}
		return b
	}
	newBtn := btn("New vault", theme.DocumentCreateIcon(), func() { u.showNewVault(nil) }, false)
	openBtn := btn("Open", theme.FolderOpenIcon(), u.pickOpen, false)
	keysBtn := btn("Change lock", theme.AccountIcon(), u.showRekey, true)
	verifyBtn := btn("Verify", theme.ConfirmIcon(), u.verify, true)
	closeBtn := btn("Close", theme.CancelIcon(), u.closeVault, true)
	u.title = widget.NewLabelWithStyle("No vault open", fyne.TextAlignLeading, fyne.TextStyle{Bold: true})
	u.title.Truncation = fyne.TextTruncateEllipsis
	top := container.NewBorder(nil, nil,
		container.NewHBox(newBtn, openBtn, widget.NewSeparator()),
		container.NewHBox(keysBtn, verifyBtn, closeBtn),
		u.title)

	u.upBtn = btn("", theme.MoveUpIcon(), u.goUp, true)
	u.pathLabel = widget.NewLabel("/")
	u.pathLabel.Truncation = fyne.TextTruncateEllipsis
	addFiles := btn("Add files", theme.ContentAddIcon(), u.pickAddFile, true)
	addFolder := btn("Add folder", theme.FolderNewIcon(), u.pickAddFolder, true)
	remove := btn("Remove", theme.DeleteIcon(), u.removeSelected, true)
	decHere := btn("Decrypt here", theme.DownloadIcon(), func() { u.decrypt(filepath.Dir(u.v.Path())) }, true)
	decHere.Importance = widget.HighImportance
	decTo := btn("Decrypt to…", theme.FolderOpenIcon(), u.pickDecryptTarget, true)
	actions := container.NewBorder(nil, nil, container.NewHBox(u.upBtn), container.NewHBox(addFiles, addFolder, remove, widget.NewSeparator(), decHere, decTo), u.pathLabel)

	u.selectAll = widget.NewCheck("Select all", func(on bool) {
		for _, e := range u.items {
			if on {
				u.selected[e.Path] = true
			} else {
				delete(u.selected, e.Path)
			}
		}
		u.list.Refresh()
		u.updateStatus()
	})
	u.vaultOnly = append(u.vaultOnly, u.selectAll)
	u.filter = widget.NewEntry()
	u.filter.SetPlaceHolder("Search this folder and below…")
	u.filter.OnChanged = func(string) { u.refresh() }
	u.vaultOnly = append(u.vaultOnly, u.filter)
	filterRow := container.NewBorder(nil, nil, u.selectAll, nil, u.filter)

	u.list = widget.NewList(func() int { return len(u.items) }, u.newRow, u.updateRow)
	u.list.OnSelected = func(id widget.ListItemID) {
		u.list.Unselect(id)
		if id < 0 || id >= len(u.items) {
			return
		}
		e := u.items[id]
		if e.IsDir() && u.filter.Text == "" {
			u.cwd = e.Path
			u.refresh()
			return
		}
		u.toggle(e.Path)
	}
	u.status = widget.NewLabel("")
	u.status.Truncation = fyne.TextTruncateEllipsis

	u.browser = container.NewBorder(container.NewVBox(actions, filterRow, widget.NewSeparator()), nil, nil, nil, u.list)

	heading := widget.NewLabelWithStyle(appName, fyne.TextAlignCenter, fyne.TextStyle{Bold: true})
	heading.SizeName = theme.SizeNameHeadingText
	sub := widget.NewLabelWithStyle("Encrypted vaults for files and folders", fyne.TextAlignCenter, fyne.TextStyle{})
	create := widget.NewButtonWithIcon("Create a new vault", theme.DocumentCreateIcon(), func() { u.showNewVault(nil) })
	create.Importance = widget.HighImportance
	open := widget.NewButtonWithIcon("Open a vault…", theme.FolderOpenIcon(), u.pickOpen)
	hint := widget.NewLabelWithStyle("Or drop a .cvault file here to open it, or files to put in a new vault.", fyne.TextAlignCenter, fyne.TextStyle{Italic: true})
	keyRow := container.NewHBox(layout.NewSpacer(),
		widget.NewButtonWithIcon("My public key", theme.AccountIcon(), u.showMyKey),
		widget.NewButtonWithIcon("New keyfile…", theme.DocumentSaveIcon(), u.generateKeyfile),
		layout.NewSpacer())
	u.welcome = container.NewCenter(container.NewVBox(heading, sub, widget.NewLabel(""),
		container.NewGridWithColumns(2, create, open), hint, widget.NewSeparator(), keyRow))

	u.body = container.NewStack(u.welcome)
	u.win.SetContent(container.NewBorder(container.NewVBox(top, widget.NewSeparator()), container.NewVBox(widget.NewSeparator(), u.status), nil, nil, u.body))
	u.win.SetOnDropped(u.onDrop)
	u.win.SetMainMenu(u.menu())
	u.setVault(nil)
}

func (u *ui) menu() *fyne.MainMenu {
	need := func(fn func()) func() {
		return func() {
			if u.v == nil {
				dialog.ShowInformation("No vault open", "Open or create a vault first.", u.win)
				return
			}
			fn()
		}
	}
	file := fyne.NewMenu("File",
		fyne.NewMenuItem("New vault…", func() { u.showNewVault(nil) }),
		fyne.NewMenuItem("Open vault…", u.pickOpen),
		fyne.NewMenuItem("Close vault", u.closeVault),
	)
	vm := fyne.NewMenu("Vault",
		fyne.NewMenuItem("Add files…", need(u.pickAddFile)),
		fyne.NewMenuItem("Add folder…", need(u.pickAddFolder)),
		fyne.NewMenuItem("Remove selected", need(u.removeSelected)),
		fyne.NewMenuItemSeparator(),
		fyne.NewMenuItem("Decrypt here", need(func() { u.decrypt(filepath.Dir(u.v.Path())) })),
		fyne.NewMenuItem("Decrypt to…", need(u.pickDecryptTarget)),
		fyne.NewMenuItemSeparator(),
		fyne.NewMenuItem("Verify integrity", need(u.verify)),
		fyne.NewMenuItem("Change lock…", need(u.showRekey)),
		fyne.NewMenuItem("Clear selection", need(func() {
			clear(u.selected)
			u.refresh()
		})),
	)
	keys := fyne.NewMenu("Keys",
		fyne.NewMenuItem("Generate my key pair…", u.showKeygen),
		fyne.NewMenuItem("Show my public key", u.showMyKey),
		fyne.NewMenuItem("Change key passphrase…", u.showKeyPassphrase),
		fyne.NewMenuItem("Generate keyfile…", u.generateKeyfile),
	)
	help := fyne.NewMenu("Help", fyne.NewMenuItem("About", func() {
		dialog.ShowInformation("About "+appName, appName+" "+version+" (vault format 1)\n\n"+
			"Files: ChaCha20-Poly1305 in 64 KiB authenticated chunks\n"+
			"Passphrases: Argon2id. Keyfiles: HKDF-SHA256\n"+
			"Public keys: ML-KEM-768 + X25519 hybrid (post-quantum), HPKE", u.win)
	}))
	return fyne.NewMainMenu(file, vm, keys, help)
}

func (u *ui) newRow() fyne.CanvasObject {
	r := &row{
		check: widget.NewCheck("", nil),
		icon:  widget.NewIcon(theme.FileIcon()),
		name:  widget.NewLabel("name"),
		size:  widget.NewLabel("000.0 MiB"),
		date:  widget.NewLabel("2006-01-02 15:04"),
	}
	r.name.Truncation = fyne.TextTruncateEllipsis
	r.size.Alignment = fyne.TextAlignTrailing
	sizeBox := container.NewGridWrap(fyne.NewSize(110, r.size.MinSize().Height), r.size)
	obj := container.NewBorder(nil, nil, container.NewHBox(r.check, r.icon), container.NewHBox(sizeBox, r.date), r.name)
	u.rows[obj] = r
	return obj
}

func (u *ui) updateRow(id widget.ListItemID, obj fyne.CanvasObject) {
	r := u.rows[obj]
	if r == nil || id >= len(u.items) {
		return
	}
	e := u.items[id]
	name := strings.TrimPrefix(e.Path, u.cwd)
	name = strings.TrimPrefix(name, "/")
	r.check.OnChanged = nil
	r.check.SetChecked(u.selected[e.Path])
	p := e.Path
	r.check.OnChanged = func(on bool) {
		if on {
			u.selected[p] = true
		} else {
			delete(u.selected, p)
		}
		u.updateStatus()
	}
	if e.IsDir() {
		r.icon.SetResource(theme.FolderIcon())
		n, b := u.v.DirStats(e.Path)
		r.name.SetText(name + "/")
		r.size.SetText(vault.FormatBytes(b))
		r.date.SetText(fmt.Sprintf("%d file(s)", n))
	} else {
		r.icon.SetResource(theme.FileIcon())
		r.name.SetText(name)
		r.size.SetText(vault.FormatBytes(e.Size))
		r.date.SetText(e.ModTime.Local().Format("2006-01-02 15:04"))
	}
}

func (u *ui) toggle(p string) {
	if u.selected[p] {
		delete(u.selected, p)
	} else {
		u.selected[p] = true
	}
	u.list.Refresh()
	u.updateStatus()
}

// setVault switches the window between the welcome screen and a vault.
func (u *ui) setVault(v *vault.Vault) {
	if u.v != nil && u.v != v {
		u.v.Close()
	}
	u.v, u.cwd = v, ""
	clear(u.selected)
	u.filter.SetText("")
	for _, d := range u.vaultOnly {
		if v == nil {
			d.Disable()
		} else {
			d.Enable()
		}
	}
	if v == nil {
		u.body.Objects = []fyne.CanvasObject{u.welcome}
		u.title.SetText("No vault open")
		u.win.SetTitle(appName + " " + version)
		u.status.SetText("Drop files or a .cvault vault onto this window.")
	} else {
		u.body.Objects = []fyne.CanvasObject{u.browser}
		u.title.SetText(filepath.Base(v.Path()))
		u.win.SetTitle(filepath.Base(v.Path()) + " — " + appName + " " + version)
		u.refresh()
	}
	u.body.Refresh()
}

func (u *ui) closeVault() { u.setVault(nil) }

func (u *ui) refresh() {
	if u.v == nil {
		return
	}
	if !u.v.IsDir(u.cwd) {
		u.cwd = ""
	}
	q := strings.ToLower(strings.TrimSpace(u.filter.Text))
	if q == "" {
		u.items = u.v.List(u.cwd)
	} else {
		u.items = nil
		for _, e := range u.v.Entries() {
			if (u.cwd == "" || strings.HasPrefix(e.Path, u.cwd+"/")) && strings.Contains(strings.ToLower(path.Base(e.Path)), q) {
				u.items = append(u.items, e)
			}
		}
	}
	// Drop selections that no longer exist.
	for p := range u.selected {
		if u.v.Find(p) == nil && !u.v.IsDir(p) {
			delete(u.selected, p)
		}
	}
	u.pathLabel.SetText("/" + u.cwd)
	if u.cwd == "" {
		u.upBtn.Disable()
	} else {
		u.upBtn.Enable()
	}
	files, size := u.v.DirStats("")
	u.title.SetText(fmt.Sprintf("%s  ·  %d file(s), %s", filepath.Base(u.v.Path()), files, vault.FormatBytes(size)))
	u.list.Refresh()
	u.updateStatus()
}

func (u *ui) goUp() {
	if i := strings.LastIndexByte(u.cwd, '/'); i >= 0 {
		u.cwd = u.cwd[:i]
	} else {
		u.cwd = ""
	}
	u.refresh()
}

func (u *ui) selectedPaths() []string {
	var out []string
	for _, e := range u.v.Entries() {
		if u.selected[e.Path] {
			out = append(out, e.Path)
		}
	}
	// Implicit folders (no entry of their own) can be selected too.
	for p := range u.selected {
		if u.v.Find(p) == nil && u.v.IsDir(p) {
			out = append(out, p)
		}
	}
	return out
}

func (u *ui) updateStatus() {
	if u.v == nil {
		return
	}
	sel := u.selectedPaths()
	if len(sel) == 0 {
		u.status.SetText("Nothing selected: Decrypt acts on everything in this folder. Drop files onto the window to add them here.")
		return
	}
	var files int
	var bytes int64
	seen := map[string]bool{}
	for _, p := range sel {
		for _, e := range u.v.Entries() {
			if !e.IsDir() && !seen[e.Path] && (e.Path == p || strings.HasPrefix(e.Path, p+"/")) {
				seen[e.Path] = true
				files++
				bytes += e.Size
			}
		}
	}
	u.status.SetText(fmt.Sprintf("%d item(s) selected: %d file(s), %s", len(sel), files, vault.FormatBytes(bytes)))
}

// ---- opening ----

func (u *ui) pickOpen() {
	d := dialog.NewFileOpen(func(r fyne.URIReadCloser, err error) {
		if err != nil || r == nil {
			return
		}
		p := r.URI().Path()
		_ = r.Close() // only the path is used
		u.lastDir = filepath.Dir(p)
		u.openPath(p)
	}, u.win)
	d.SetFilter(storage.NewExtensionFileFilter([]string{".cvault"}))
	u.setLocation(d)
	d.Show()
}

func (u *ui) setLocation(d *dialog.FileDialog) {
	if l, err := storage.ListerForURI(storage.NewFileURI(u.lastDir)); err == nil {
		d.SetLocation(l)
	}
}

func (u *ui) openPath(p string) {
	info, err := vault.Inspect(p)
	if err != nil {
		dialog.ShowError(err, u.win)
		return
	}
	u.showUnlock(p, info)
}

func uriPaths(uris []fyne.URI) []string {
	var out []string
	for _, x := range uris {
		if x.Scheme() == "file" {
			out = append(out, filepath.FromSlash(x.Path()))
		}
	}
	return out
}

func (u *ui) onDrop(_ fyne.Position, uris []fyne.URI) {
	if u.busy {
		return
	}
	paths := uriPaths(uris)
	if len(paths) == 0 {
		return
	}
	if u.v == nil {
		if len(paths) == 1 {
			if _, err := vault.Inspect(paths[0]); err == nil {
				u.openPath(paths[0])
				return
			}
		}
		u.showNewVault(paths)
		return
	}
	if len(paths) == 1 {
		if _, err := vault.Inspect(paths[0]); err == nil {
			d := dialog.NewCustomWithoutButtons("Vault dropped", widget.NewLabel(filepath.Base(paths[0])+" is a Crypt Vault file."), u.win)
			d.SetButtons([]fyne.CanvasObject{
				widget.NewButton("Cancel", func() { d.Hide() }),
				widget.NewButton("Store it in this vault", func() { d.Hide(); u.add(paths, false) }),
				&widget.Button{Text: "Open it", Importance: widget.HighImportance, OnTapped: func() { d.Hide(); u.openPath(paths[0]) }},
			})
			d.Show()
			return
		}
	}
	names := make([]string, 0, 3)
	for _, p := range paths[:min(3, len(paths))] {
		names = append(names, filepath.Base(p))
	}
	more := ""
	if len(paths) > 3 {
		more = fmt.Sprintf(" and %d more", len(paths)-3)
	}
	dialog.ShowConfirm("Add to vault", fmt.Sprintf("Encrypt %s%s into /%s?", strings.Join(names, ", "), more, u.cwd), func(ok bool) {
		if ok {
			u.add(paths, false)
		}
	}, u.win)
}

// ---- adding / removing ----

func (u *ui) pickAddFile() {
	d := dialog.NewFileOpen(func(r fyne.URIReadCloser, err error) {
		if err != nil || r == nil {
			return
		}
		p := r.URI().Path()
		_ = r.Close() // only the path is used
		u.lastDir = filepath.Dir(p)
		u.add([]string{p}, false)
	}, u.win)
	d.SetConfirmText("Add")
	u.setLocation(d)
	d.Show()
}

func (u *ui) pickAddFolder() {
	d := dialog.NewFolderOpen(func(l fyne.ListableURI, err error) {
		if err != nil || l == nil {
			return
		}
		u.lastDir = filepath.Dir(l.Path())
		u.add([]string{l.Path()}, false)
	}, u.win)
	d.SetConfirmText("Add folder")
	u.setLocation(d)
	d.Show()
}

func (u *ui) add(paths []string, overwrite bool) {
	v, dest := u.v, u.cwd
	var warnings []string
	var res *vault.AddResult
	u.runTask("Encrypting", "Adding files…", func(progress vault.ProgressFunc) error {
		var err error
		res, err = v.Add(paths, vault.AddOptions{
			Dest: dest, Overwrite: overwrite, Progress: progress,
			Warn: func(m string) { warnings = append(warnings, m) },
		})
		return err
	}, func(err error) {
		var ce *vault.ConflictError
		if errors.As(err, &ce) {
			dialog.ShowConfirm("Replace existing files?", ce.Error()+"\n\nReplace them with the new versions?", func(ok bool) {
				if ok {
					u.add(paths, true)
				}
			}, u.win)
			return
		}
		u.refresh()
		if err != nil {
			dialog.ShowError(err, u.win)
			return
		}
		msg := fmt.Sprintf("Added %d file(s) (%s) and %d folder(s).", res.Files, vault.FormatBytes(res.Bytes), res.Dirs)
		if len(warnings) > 0 {
			msg += "\n\nSkipped:\n" + strings.Join(warnings[:min(len(warnings), 8)], "\n")
			if len(warnings) > 8 {
				msg += fmt.Sprintf("\n… and %d more", len(warnings)-8)
			}
			dialog.ShowInformation("Files added", msg, u.win)
		} else {
			u.status.SetText(msg)
		}
	})
}

func (u *ui) removeSelected() {
	sel := u.selectedPaths()
	if len(sel) == 0 {
		dialog.ShowInformation("Remove", "Tick the files or folders to remove first.", u.win)
		return
	}
	shown := sel[:min(len(sel), 8)]
	msg := fmt.Sprintf("Permanently remove %d item(s) from the vault?\n\n%s", len(sel), strings.Join(shown, "\n"))
	if len(sel) > len(shown) {
		msg += "\n…"
	}
	d := dialog.NewConfirm("Remove from vault", msg, func(ok bool) {
		if !ok {
			return
		}
		v := u.v
		u.runTask("Removing", "Rewriting vault…", func(progress vault.ProgressFunc) error {
			_, err := v.Remove(sel, progress)
			return err
		}, func(err error) {
			clear(u.selected)
			u.refresh()
			if err != nil {
				dialog.ShowError(err, u.win)
			}
		})
	}, u.win)
	d.SetConfirmText("Remove")
	d.Show()
}

// ---- decrypting ----

func (u *ui) pickDecryptTarget() {
	d := dialog.NewFolderOpen(func(l fyne.ListableURI, err error) {
		if err != nil || l == nil {
			return
		}
		u.lastDir = l.Path()
		u.decrypt(l.Path())
	}, u.win)
	d.SetConfirmText("Decrypt here")
	u.setLocation(d)
	d.Show()
}

// commonParent returns the deepest vault folder containing all paths' parents.
func commonParent(paths []string) string {
	var common []string
	for i, p := range paths {
		dir := path.Dir(p)
		if dir == "." {
			return ""
		}
		parts := strings.Split(dir, "/")
		if i == 0 {
			common = parts
			continue
		}
		n := 0
		for n < len(common) && n < len(parts) && common[n] == parts[n] {
			n++
		}
		common = common[:n]
	}
	return strings.Join(common, "/")
}

func (u *ui) decrypt(dest string) {
	sel := u.selectedPaths()
	opts := vault.ExtractOptions{}
	if len(sel) > 0 {
		opts.Paths = sel
		opts.StripPrefix = commonParent(sel)
	} else {
		if len(u.v.List(u.cwd)) == 0 {
			dialog.ShowInformation("Nothing to decrypt", "This folder is empty.", u.win)
			return
		}
		if u.cwd != "" {
			opts.Paths = []string{u.cwd}
		}
		opts.StripPrefix = u.cwd
	}
	conflicts, err := u.v.ExtractConflicts(dest, opts)
	if err != nil {
		dialog.ShowError(err, u.win)
		return
	}
	if len(conflicts) == 0 {
		u.runExtract(dest, opts)
		return
	}
	msg := fmt.Sprintf("%d file(s) already exist in %s, for example:\n%s", len(conflicts), dest, filepath.Base(conflicts[0]))
	var d *dialog.CustomDialog
	choose := func(p vault.ExistingPolicy) func() {
		return func() {
			d.Hide()
			opts.Existing = p
			u.runExtract(dest, opts)
		}
	}
	d = dialog.NewCustomWithoutButtons("Files already exist", widget.NewLabel(msg), u.win)
	d.SetButtons([]fyne.CanvasObject{
		widget.NewButton("Cancel", func() { d.Hide() }),
		widget.NewButton("Skip existing", choose(vault.ExistingSkip)),
		&widget.Button{Text: "Overwrite", Importance: widget.DangerImportance, OnTapped: choose(vault.ExistingOverwrite)},
	})
	d.Show()
}

func (u *ui) runExtract(dest string, opts vault.ExtractOptions) {
	v := u.v
	var res *vault.ExtractResult
	start := time.Now()
	u.runTask("Decrypting", "Decrypting files…", func(progress vault.ProgressFunc) error {
		opts.Progress = progress
		var err error
		res, err = v.Extract(dest, opts)
		return err
	}, func(err error) {
		if res == nil {
			dialog.ShowError(err, u.win)
			return
		}
		msg := fmt.Sprintf("Decrypted %d file(s) (%s) in %s to:\n%s", res.Files, vault.FormatBytes(res.Bytes), vault.FormatDuration(time.Since(start)), dest)
		if len(res.Skipped) > 0 {
			msg += fmt.Sprintf("\n\nSkipped %d existing file(s).", len(res.Skipped))
		}
		if len(res.Failed) > 0 {
			msg += fmt.Sprintf("\n\n%d item(s) FAILED (damaged, tampered, or unsupported name):", len(res.Failed))
			for _, f := range res.Failed[:min(len(res.Failed), 8)] {
				msg += "\n" + f.Error()
			}
		}
		d := dialog.NewCustomWithoutButtons("Decryption finished", widget.NewLabel(msg), u.win)
		d.SetButtons([]fyne.CanvasObject{
			widget.NewButtonWithIcon("Show folder", theme.FolderOpenIcon(), func() {
				d.Hide()
				p := filepath.ToSlash(dest)
				if !strings.HasPrefix(p, "/") {
					p = "/" + p // Windows drive paths
				}
				if err := u.app.OpenURL(&url.URL{Scheme: "file", Path: p}); err != nil {
					dialog.ShowError(fmt.Errorf("could not open the folder: %w", err), u.win)
				}
			}),
			widget.NewButton("OK", func() { d.Hide() }),
		})
		d.Show()
		clear(u.selected)
		u.refresh()
	})
}

func (u *ui) verify() {
	v := u.v
	var bad []vault.FileError
	u.runTask("Verifying", "Checking every file…", func(progress vault.ProgressFunc) error {
		var err error
		bad, err = v.Verify(progress)
		return err
	}, func(err error) {
		if err != nil {
			dialog.ShowError(err, u.win)
			return
		}
		files, size := v.DirStats("")
		if len(bad) == 0 {
			dialog.ShowInformation("Verification passed", fmt.Sprintf("All %d file(s) (%s) are intact.", files, vault.FormatBytes(size)), u.win)
			return
		}
		msg := fmt.Sprintf("%d of %d file(s) are damaged or were tampered with:\n", len(bad), files)
		for _, b := range bad[:min(len(bad), 10)] {
			msg += "\n" + b.Path
		}
		dialog.ShowError(errors.New(msg), u.win)
	})
}

// ---- background tasks ----

// runTask runs work off the UI thread behind a modal progress dialog. If
// msg starts with "~" an indeterminate bar is shown.
func (u *ui) runTask(title, msg string, work func(progress vault.ProgressFunc) error, done func(err error)) {
	u.busy = true
	label := widget.NewLabel(msg)
	label.Truncation = fyne.TextTruncateEllipsis
	bar := widget.NewProgressBar()
	infinite := widget.NewProgressBarInfinite()
	infinite.Hide()
	if strings.HasPrefix(msg, "~") {
		label.SetText(msg[1:])
		bar.Hide()
		infinite.Show()
	}
	content := container.NewVBox(label, bar, infinite)
	d := dialog.NewCustomWithoutButtons(title, container.NewGridWrap(fyne.NewSize(460, content.MinSize().Height), content), u.win)
	d.Show()
	var last time.Time
	progress := func(doneB, total int64, name string) {
		if time.Since(last) < 50*time.Millisecond {
			return
		}
		last = time.Now()
		fyne.Do(func() {
			if total > 0 {
				bar.SetValue(float64(doneB) / float64(total))
			}
			label.SetText(fmt.Sprintf("%s / %s  %s", vault.FormatBytes(doneB), vault.FormatBytes(total), name))
		})
	}
	go func() {
		err := work(progress)
		fyne.Do(func() {
			d.Hide()
			u.busy = false
			done(err)
		})
	}()
}
