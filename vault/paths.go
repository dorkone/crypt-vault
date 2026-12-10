package vault

import (
	"os"
	"path/filepath"
)

// DefaultIdentityPath is where `keygen` stores the user's private key and
// where it is looked for when opening vaults: $CRYPT_VAULT_IDENTITY, or
// <user config dir>/crypt-vault/identity.txt.
func DefaultIdentityPath() string {
	if p := os.Getenv("CRYPT_VAULT_IDENTITY"); p != "" {
		return p
	}
	dir, err := os.UserConfigDir()
	if err != nil {
		return ""
	}
	return filepath.Join(dir, "crypt-vault", "identity.txt")
}
