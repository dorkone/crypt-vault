package main

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/driver"
	"fyne.io/fyne/v2/storage"
	"fyne.io/fyne/v2/widget"
	"github.com/ncruces/zenity"

	"github.com/dorkone/crypt-vault/vault"
)

// File and folder pickers use the operating system's own dialog: Explorer's
// on Windows, Finder's on macOS, and zenity, kdialog, qarma or matedialog on
// Linux when one is installed. Without one, or if the system dialog fails to
// start, Fyne's built-in picker is shown instead.

// nativeDialogs can be switched off; the tests do, so they never open a
// system dialog.
var nativeDialogs = true

// fileType limits a file picker to one extension. The system dialog also
// offers "All files"; the built-in one shows only matching files.
type fileType struct {
	name string // e.g. "Crypt Vault files"
	ext  string // e.g. ".cvault"
}

// pickFiles asks for existing files, starting in the last folder used. With
// multiple set the system dialog lets several be chosen; the built-in one
// always returns a single file. confirm labels the built-in picker's button.
func (u *ui) pickFiles(title, confirm string, multiple bool, ft *fileType, onPick func(paths []string)) {
	dir := existingDir(u.lastDir)
	opts := u.dialogOptions(title, dir)
	if ft != nil {
		opts = append(opts, zenity.FileFilters{
			{Name: ft.name, Patterns: []string{"*" + ft.ext}, CaseFold: true},
			{Name: "All files", Patterns: []string{"*"}},
		})
	}
	u.native(func() ([]string, error) {
		if multiple {
			return zenity.SelectFileMultiple(opts...)
		}
		p, err := zenity.SelectFile(opts...)
		return []string{p}, err
	}, onPick, func() {
		d := dialog.NewFileOpen(func(r fyne.URIReadCloser, err error) {
			if err != nil {
				dialog.ShowError(err, u.win)
				return
			}
			if r == nil {
				return
			}
			p := r.URI().Path()
			_ = r.Close() // only the path is used
			onPick([]string{p})
		}, u.win)
		if confirm != "" {
			d.SetConfirmText(confirm)
		}
		if ft != nil {
			d.SetFilter(storage.NewExtensionFileFilter([]string{ft.ext}))
		}
		u.showFallback(d, dir)
	})
}

// pickFile asks for one existing file.
func (u *ui) pickFile(title, confirm string, ft *fileType, onPick func(path string)) {
	u.pickFiles(title, confirm, false, ft, func(paths []string) { onPick(paths[0]) })
}

// pickFolder asks for a folder, starting in start if it exists and otherwise
// in the last folder used.
func (u *ui) pickFolder(title, confirm, start string, onPick func(path string)) {
	dir := existingDir(start, u.lastDir)
	opts := append(u.dialogOptions(title, dir), zenity.Directory())
	u.native(func() ([]string, error) {
		p, err := zenity.SelectFile(opts...)
		return []string{p}, err
	}, func(paths []string) { onPick(paths[0]) }, func() {
		d := dialog.NewFolderOpen(func(l fyne.ListableURI, err error) {
			if err != nil {
				dialog.ShowError(err, u.win)
				return
			}
			if l != nil {
				onPick(l.Path())
			}
		}, u.win)
		if confirm != "" {
			d.SetConfirmText(confirm)
		}
		u.showFallback(d, dir)
	})
}

// native shows a system dialog when there is one, and the built-in picker
// (fallback) when there isn't.
func (u *ui) native(run func() ([]string, error), onPick func([]string), fallback func()) {
	if !nativeDialogs || !zenity.IsAvailable() {
		fallback()
		return
	}
	u.runNative(run, onPick, fallback)
}

// runNative runs a system dialog off the UI thread. Meanwhile the window is
// covered by a notice, so nothing in it changes while the dialog is open (on
// Windows the dialog is also modal to the window; elsewhere it is a separate
// window that could otherwise end up behind this one).
func (u *ui) runNative(run func() ([]string, error), onPick func([]string), fallback func()) {
	msg := widget.NewLabel("Choose in the file dialog. It opens in a window of its own.")
	wait := dialog.NewCustomWithoutButtons("File dialog open", msg, u.win)
	wait.Show()
	go func() {
		paths, err := run()
		fyne.Do(func() {
			wait.Hide()
			nativeResult(paths, err, onPick, fallback)
		})
	}()
}

// nativeResult hands on a system dialog's result: a pick goes to onPick, a
// cancel does nothing, and an error means the dialog couldn't be shown, so
// the built-in picker is shown instead.
func nativeResult(paths []string, err error, onPick func([]string), fallback func()) {
	paths = slices.DeleteFunc(paths, func(p string) bool { return p == "" })
	switch {
	case err == nil && len(paths) > 0:
		onPick(paths)
	case err == nil || errors.Is(err, zenity.ErrCanceled):
		// cancelled
	default:
		fallback()
	}
}

func (u *ui) dialogOptions(title, dir string) []zenity.Option {
	opts := []zenity.Option{zenity.Title(title)}
	if dir != "" {
		if !strings.HasSuffix(dir, string(filepath.Separator)) {
			dir += string(filepath.Separator) // a trailing separator marks a folder
		}
		opts = append(opts, zenity.Filename(dir))
	}
	// On Windows, make the dialog modal to the main window. macOS and Linux
	// take other kinds of id here, which Fyne doesn't provide.
	if runtime.GOOS == "windows" {
		if nw, ok := u.win.(driver.NativeWindow); ok {
			var hwnd uintptr
			nw.RunNative(func(ctx any) {
				if wc, ok := ctx.(driver.WindowsWindowContext); ok {
					hwnd = wc.HWND
				}
			})
			if hwnd != 0 {
				opts = append(opts, zenity.Attach(hwnd))
			}
		}
	}
	return opts
}

// showFallback shows a built-in picker at half the window's size, or Fyne's
// minimum if that is larger (it can't be resized by hand), and starts it in
// dir.
func (u *ui) showFallback(d *dialog.FileDialog, dir string) {
	if dir != "" {
		if l, err := storage.ListerForURI(storage.NewFileURI(dir)); err == nil {
			d.SetLocation(l)
		}
	}
	c := u.win.Canvas()
	d.Resize(fyne.NewSize(c.Size().Width*0.5, c.Size().Height*0.5)) // never below Fyne's minimum
	d.Show()
	// Fyne centres the dialog before applying the size; centre it again.
	if top := c.Overlays().Top(); top != nil {
		top.Refresh()
	}
}

// existingDir returns the first of dirs that is an existing folder, or "".
func existingDir(dirs ...string) string {
	for _, d := range dirs {
		if d == "" {
			continue
		}
		if st, err := os.Stat(d); err == nil && st.IsDir() {
			return d
		}
	}
	return ""
}

// stillOpen reports whether v is still the open vault. Pickers that act on
// the vault check it first: on macOS the menu bar stays usable while a dialog
// is open, so the vault could be closed or replaced before the pick arrives.
func (u *ui) stillOpen(v *vault.Vault) bool {
	return v != nil && u.v == v
}
