# Crypt Vault

Encrypted vaults for files and folders, for cold storage and for sending files
to colleagues. One `.cvault` file holds any number of files and folders; names,
sizes and contents are all encrypted. Runs on Linux, Windows and macOS.

* **Command line** (`crypt-vault`): a single static binary, pure Go, no dependencies.
* **GUI** (`crypt-vault-gui`, or *Crypt Vault.app* on macOS): a desktop app
  with drag and drop, built with Fyne.

**Status: in development.** Nothing has been released yet. The vault format
([FORMAT.md](FORMAT.md)) may still change before the first release, and vaults
made by one development build may not open in the next. Don't use it as the
only copy of anything yet.

## Features

* Create, open, add, remove, list, extract selected items, extract everything,
  extract to the vault's own folder ("decrypt here") or to any folder.
* Each vault has exactly **one lock**, chosen when it is created:
  * **passphrase**, hardened with Argon2id. You choose the memory cost, time
    cost and parallelism (up to 4) and see an estimated unlock time for this
    computer before you commit.
  * **keyfile**: any file, or a generated printable one you can back up on paper.
  * **public keys**: post-quantum hybrid ML-KEM-768 + X25519 (HPKE "X-Wing").
    Send a vault to colleagues without sharing a password; each listed person
    opens it with their own private key.
* **rekey** changes the lock (new passphrase, keyfile or public keys) and
  re-encrypts everything under a new master key, so the old secret stops working.
* Authenticated encryption throughout. `verify` names exactly which files are
  damaged. Extraction never writes a file that fails its integrity check.
* Crash-safe: every change is written to a temporary file and atomically
  renamed, so an interrupted operation leaves the old vault intact.
* Safe extraction: path traversal is blocked, symlinks are never created, and
  existing files are not overwritten unless you ask.
* Documented format ([FORMAT.md](FORMAT.md)) so the data can be recovered in
  years to come, even without this tool.

### About "post-quantum"

Passphrase and keyfile vaults use only symmetric cryptography with 256-bit keys
(ChaCha20-Poly1305, HKDF-SHA256, Argon2id). Quantum computers at best halve
the effective strength of symmetric ciphers (Grover's algorithm), which leaves
roughly 128 bits, so these vaults are already quantum-resistant. The algorithms
that quantum computers break are public-key ones. The **public-key mode** therefore
uses ML-KEM-768 (NIST FIPS 203) combined with X25519, which stays secure as
long as either algorithm holds. Everything comes from Go's standard library
(`crypto/hpke`, `crypto/mlkem`) plus `golang.org/x/crypto` for Argon2id and
ChaCha20-Poly1305.

## CLI quick start

```sh
# Create a vault (you'll be prompted for a passphrase) and add a folder
crypt-vault new taxes.cvault ~/Documents/Tax

# See how long unlocking will take with different settings
crypt-vault bench
crypt-vault new --preset strong archive.cvault ./records
crypt-vault new --memory 2G --time 5 --parallelism 4 archive.cvault ./records

crypt-vault ls -l taxes.cvault
crypt-vault add taxes.cvault receipts/ --to 2026
crypt-vault rm taxes.cvault 2026/receipts/old.pdf 'drafts/*.tmp'
crypt-vault x taxes.cvault                         # decrypt everything here
crypt-vault x taxes.cvault 2026 -o ~/restore       # decrypt one folder to a target
crypt-vault cat taxes.cvault notes.txt | less
crypt-vault verify taxes.cvault

# Interactive session: unlock once, then ls/cd/add/rm/x.
# Drag files from your file manager into the terminal to add them.
crypt-vault taxes.cvault
```

To open a vault, give what it is locked with (`crypt-vault info` shows which):
passphrase vaults prompt for the passphrase, keyfile vaults need `-k FILE`, and
public-key vaults use your private key (`-i FILE`, or the one `crypt-vault keygen`
saved).

### Sending files to colleagues (post-quantum public keys)

```sh
# Each person, once:
crypt-vault keygen                 # saves your private key in your config folder
                                   # (used automatically) and prints your public key

# Swap public keys (the .pub file or the printed line). Before trusting a key
# you got online, read the fingerprints to each other over a call:
crypt-vault pubkey                 # shows your fingerprint

# Sender:
crypt-vault new -r alice.pub -r bob.pub handoff.cvault contract.pdf designs/
# or keep a team list (one key per line, # comments allowed):
crypt-vault new -R team.recipients handoff.cvault ./files

# Recipient:
crypt-vault x handoff.cvault
```

Only the listed people can open it. Add your own public key (`-r` with your
`.pub` file) if you want to be able to open it too.

Your private key is protected with a passphrase, asked each time it is used
(Argon2id, `fast` preset by default; the same `--preset`/`-m`/`-t`/`--parallelism`
options apply). `--no-passphrase` stores it unencrypted, which is only sensible
on an encrypted disk. To change, add or remove the passphrase later:

```sh
crypt-vault keygen --change-passphrase              # your own key
crypt-vault keygen --change-passphrase -i other.txt --preset standard
```

The key itself stays the same, so your public key and the vaults sent to you
are unaffected. Copies of the old key file keep the old passphrase.

### Cold storage recipe

Either a strong passphrase:

```sh
crypt-vault new --preset strong vault.cvault ./archive
crypt-vault verify vault.cvault    # run periodically on every copy
```

or a keyfile (256 random bits, printable so a backup can go on paper):

```sh
crypt-vault keyfile archive.key    # keep at least two copies, away from the vault
crypt-vault new -k archive.key vault.cvault ./archive
crypt-vault verify -k archive.key vault.cvault
```

* Keep at least two copies of the vault on different media, along with the
  `crypt-vault` binaries for your platforms and `FORMAT.md`.
* There is exactly one way into a vault. Lose the passphrase or every copy of
  the keyfile and the data is gone; nobody can recover it.
* `crypt-vault rekey` changes the passphrase or keyfile and re-encrypts everything
  under a new master key, for example when a person who knew the passphrase
  leaves. Copies of the vault made before keep the old lock.

## GUI

Run `crypt-vault-gui` (on Windows, double-click `crypt-vault-gui.exe`; on macOS,
open *Crypt Vault.app*).

* **New vault**: choose a folder and name, then lock it with a passphrase, a
  keyfile, or public keys. The Argon2id sliders show the estimated unlock
  time and the RAM needed as you move them.
* **Drop files** on the window to add them to the folder you're viewing. Drop a
  `.cvault` file to open it. Dropping files with no vault open starts a new
  vault containing them.
* Tick items to select them (selections persist across folders). Click a folder
  to open it.
* **Decrypt here** writes to the vault's own folder. **Decrypt to…** asks for a
  target. With nothing ticked, both act on the current folder.
* **Change lock**: set a new passphrase, keyfile or public keys; the vault is
  re-encrypted under a new master key.
* The **Keys** menu generates your key pair (with or without a passphrase, and
  the same Argon2id settings as vaults), changes your key's passphrase, shows
  your public key, and generates keyfiles.
* File and folder pickers use the system's own dialog; **Add files** can take
  several files at once there. On Linux that needs `zenity` or `kdialog` (or
  the compatible `qarma` or `matedialog`); without one, a built-in picker is
  shown instead.

## Choosing Argon2id settings

| preset   | memory | time | parallelism | use |
|----------|--------|------|-------------|-----|
| fast     | 256 MiB | 3 | 4 | low-value data, quick transfers |
| standard | 1 GiB  | 4 | 4 | default |
| strong   | 2 GiB  | 6 | 4 | long-term storage |
| paranoid | 4 GiB  | 10 | 4 | maximum; every opener needs 4 GiB RAM |

Memory cost does the most to resist GPU and ASIC cracking. Every computer that
opens the vault needs that much **free** RAM, so plan for the weakest laptop
in the team. The settings are stored in the vault, so you can raise them later
with `crypt-vault rekey --preset strong`. A long random passphrase (5+ diceware
words) matters more than any setting.

## Limitations and notes

* Adding or removing files rewrites the vault: existing encrypted data is copied
  without re-encryption, so it runs at disk speed, but it needs free space equal
  to the vault's size. Vaults that change often are best kept small.
* Visible without a key: the vault's total size, its lock type, the Argon2id
  settings, and for public-key vaults how many recipients there are (not who).
  File names, sizes, count and contents stay hidden.
* There is no sender authentication: anyone with your public key can make a
  vault for you, and anyone who can open a shared vault can also modify it for
  the others. Confirm unexpected vaults or changes through another channel.
* Extracted files are always created readable only by you (0600, or 0700 for
  programs). Permissions stored in the vault are not restored, and existing
  folders are never changed.
* If the vault file changes underneath an open session (another window,
  program or colleague), the next change is refused instead of corrupting
  data. Reopen the vault and try again.
* The tool does not securely delete the original plaintext files after
  encryption. On SSDs and journaling or copy-on-write filesystems this cannot
  be done reliably anyway; use full-disk encryption on machines that handle
  plaintext.
* Symbolic links inside added folders are skipped (with a warning), not followed.
* Files are not compressed. Compressing before encrypting would make the
  encrypted size depend on the content, which leaks information about it. If
  you want smaller vaults, zip the files first.

## Building

Requires **Go 1.27.4 or newer** (for `crypto/hpke` with ML-KEM) and `make`. The
command-line tool is pure Go; the GUI also needs a C compiler and, on Linux,
the OpenGL and X11 headers.

```sh
make                 # native command-line tool and GUI into dist/
make cli             # the command-line tool for every platform (builds anywhere)
make windows         # the GUI and command-line .exe for Windows, with icons (on Linux, needs mingw-w64)
make macos-app       # on a Mac: dist/Crypt Vault.app   (GOARCH=amd64 or arm64 to choose)
make test            # vet and the test suite            (TESTFLAGS="-short -race" as in CI)
make lint            # formatting, unhandled errors, deprecated APIs
make vuln            # known vulnerabilities in dependencies
make run             # build and start the GUI
make info            # show which toolchain a build would use
make clean
```

`make VERSION=v1.2.3 …` stamps the build; `crypt-vault version` and the GUI's
title bar show it. By default the current git tag or commit is used.

Just the command-line tool, without cloning:
`go install github.com/dorkone/crypt-vault/cmd/crypt-vault@latest`

### What each platform needs

- **Linux:** `sudo apt install pkg-config libgl1-mesa-dev xorg-dev libwayland-dev libxkbcommon-dev`
- **Windows:** build it from Linux with `make windows`
  (`sudo apt install gcc-mingw-w64-x86-64`). The `.exe` files are self-contained.
- **macOS:** the Xcode command-line tools, then `make macos-app`.

### Files worth knowing about

- `vault/` — the vault format and all the cryptography. `cmd/crypt-vault/` is
  the command-line tool and `cmd/crypt-vault-gui/` the GUI; both only call
  `vault`.
- `FORMAT.md` — the file format, detailed enough to write a decoder from.
- `assets/` — files compiled into the program. `assets/icon/` holds the icon:
  `.ico` for Windows, `.icns` for the macOS bundle, PNG for the window icon,
  and the SVG source. `assets/macos/Info.plist` describes the macOS bundle.
- `cmd/*/rsrc_windows_amd64.syso` — generated by `make windows` and not kept
  in git: the icon compiled into the Windows resource format. The Go linker
  includes any `*_windows_amd64.syso` file in a main package automatically,
  which is how the `.exe` files get their icon.

## Releases (GitHub Actions)

- The repository accepts only signed commits and tags, and no force pushes.
  Set `commit.gpgsign` and `tag.gpgsign` (or use `git commit -S` and
  `git tag -s`) before pushing.
- `.github/workflows/ci.yml` runs the lint checks, a vulnerability scan, the
  tests under the race detector, and the Linux, Windows and command-line
  builds on every push and pull request.
- `.github/workflows/release.yml` runs when a tag starting with `v` is pushed:

  ```sh
  git tag -s v0.1.0       # first line of the message = release title, the rest = notes
  git push origin v0.1.0
  ```

  It runs the tests, builds everything, and publishes a GitHub release with
  one archive per platform, a `SHA256SUMS.txt`, the checksums in the release
  notes, and a build-provenance attestation. A tag containing a hyphen
  (`v0.1.0-rc1`) is published as a pre-release. Started by hand from the
  Actions tab, it builds everything and keeps the files as workflow artifacts
  without creating a release.

  | Archive | Contains |
  |---|---|
  | `linux-amd64.tar.gz`, `windows-amd64.zip` | command-line tool and GUI |
  | `macos-arm64.zip`, `macos-amd64.zip` | command-line tool and *Crypt Vault.app* |
  | `linux-arm64.tar.gz`, `windows-arm64.zip` | command-line tool |

  Every archive also holds `README.md`, `FORMAT.md` and `LICENSE`. Check a
  download with `sha256sum -c SHA256SUMS.txt`, and its origin with
  `gh attestation verify <file> --repo dorkone/crypt-vault`.

The macOS app and command-line tool are ad-hoc signed, not signed with an Apple
developer identity, so macOS asks for confirmation on first start (right-click
the app → Open; for the command-line tool, `xattr -d com.apple.quarantine
crypt-vault`). The Windows `.exe` files are unsigned, so SmartScreen may warn.

## Licence

Crypt Vault is licensed under the **GNU General Public License v3.0** — see
`LICENSE`.
