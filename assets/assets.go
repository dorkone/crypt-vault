// Package assets holds files compiled into the program.
package assets

import _ "embed"

// IconPNG is the window/taskbar icon shown at run time. (The icon of the
// Windows .exe files comes from icon/app.rc, compiled by "make windows", and
// the macOS one from icon/crypt-vault.icns.)
//
//go:embed icon/icon-256.png
var IconPNG []byte
