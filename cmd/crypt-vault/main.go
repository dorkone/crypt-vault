// Command crypt-vault creates and manages encrypted vault files.
package main

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/dorkone/crypt-vault/vault"
)

// version is printed by "crypt-vault version". The Makefile replaces it at
// build time with the git tag (-ldflags "-X main.version=..."); a plain
// "go build" leaves it as "dev".
var version = "dev"

type command struct {
	name    string
	aliases []string
	summary string
	usage   string
	run     func(args []string) error
}

var commands []*command

func init() {
	commands = []*command{
		cmdNew, cmdAdd, cmdRemove, cmdList, cmdExtract, cmdCat, cmdVerify, cmdShell,
		cmdInfo, cmdRekey, cmdKeygen, cmdPubkey, cmdKeyfile, cmdBench,
		{name: "help", summary: "show help for a command", usage: "crypt-vault help [command]", run: runHelp},
		{name: "version", summary: "print the version", usage: "crypt-vault version", run: func([]string) error {
			outf("crypt-vault %s (vault format 1)\n", version)
			return nil
		}},
	}
}

func findCommand(name string) *command {
	for _, c := range commands {
		if c.name == name {
			return c
		}
		for _, a := range c.aliases {
			if a == name {
				return c
			}
		}
	}
	return nil
}

const unlockHelp = `
Unlocking (give what the vault is locked with; 'crypt-vault info' shows which):
  passphrase              you are prompted for it
      --passphrase-file F read the passphrase from a file instead
  -k, --keyfile FILE      the keyfile, for a keyfile-locked vault
  -i, --identity FILE     your private key, for a vault locked to public keys.
                          Default: $CRYPT_VAULT_IDENTITY, or the key
                          'crypt-vault keygen' saved`

// kdfHelp describes the Argon2id options; def names the default preset ("" if
// the command has its own default).
func kdfHelp(def string) string {
	var names []string
	for _, p := range vault.Presets {
		if p.Name == def {
			names = append(names, p.Name+" (default)")
		} else {
			names = append(names, p.Name)
		}
	}
	return `
Passphrase hardening (Argon2id):
      --preset NAME       ` + strings.Join(names, " | ") + `
  -m, --memory SIZE       memory cost, e.g. 512M, 1G, 4G
  -t, --time N            passes over memory (1-100)
      --parallelism N     lanes/threads (1-4)
  Run 'crypt-vault bench' to see how long each setting takes on this computer.`
}

func usage() {
	stderrf(`crypt-vault %s - encrypted vaults for files and folders

Usage: crypt-vault <command> [options] <vault> [args]
       crypt-vault <vault>       open an interactive session

Commands:
`, version)
	for _, c := range commands {
		name := c.name
		if len(c.aliases) > 0 {
			name += " (" + strings.Join(c.aliases, ", ") + ")"
		}
		stderrf("  %-21s %s\n", name, c.summary)
	}
	stderrf("%s", `
Run 'crypt-vault help <command>' for details. Examples:
  crypt-vault new secrets.cvault ~/Documents/tax        lock with a passphrase
  crypt-vault new -k backup.key photos.cvault ~/Photos  lock with a keyfile
  crypt-vault new -r alice.pub drop.cvault a.pdf        lock to a colleague's public key
  crypt-vault ls -l secrets.cvault                      list with sizes and dates
  crypt-vault x secrets.cvault -o ~/restore             decrypt everything to a folder
`)
}

func runHelp(args []string) error {
	if len(args) == 0 {
		usage()
		return nil
	}
	c := findCommand(args[0])
	if c == nil {
		return fmt.Errorf("unknown command %q", args[0])
	}
	stderrf("%s\n\n%s\n", c.summary, strings.TrimSpace(c.usage))
	return nil
}

func main() {
	args := os.Args[1:]
	if len(args) == 0 {
		usage()
		os.Exit(2)
	}
	switch args[0] {
	case "-h", "--help", "-help":
		usage()
		return
	case "-v", "--version":
		args[0] = "version"
	}
	c := findCommand(args[0])
	if c == nil {
		// "crypt-vault some.cvault" opens an interactive session.
		if _, err := vault.Inspect(args[0]); err == nil {
			c, args = cmdShell, append([]string{"shell"}, args...)
		} else if _, statErr := os.Stat(args[0]); statErr == nil {
			errorf("crypt-vault: %v", err)
			os.Exit(1)
		} else {
			errorf("crypt-vault: unknown command %q (run 'crypt-vault help')", args[0])
			os.Exit(2)
		}
	}
	if err := c.run(args[1:]); err != nil {
		if errors.Is(err, errUsage) {
			stderrf("%s\n", strings.TrimSpace(c.usage))
			os.Exit(2)
		}
		errorf("crypt-vault %s: %v", c.name, err)
		os.Exit(1)
	}
}
