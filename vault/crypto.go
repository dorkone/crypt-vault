package vault

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"

	"golang.org/x/crypto/chacha20poly1305"
)

// Domain-separation labels. Changing any of these breaks compatibility.
const (
	labelHeaderMAC    = "crypt-vault v1 header mac"
	labelIndex        = "crypt-vault v1 index"
	labelFile         = "crypt-vault v1 file"
	labelKeyfile      = "crypt-vault v1 keyfile"
	labelRecipient    = "crypt-vault v1 recipient"
	labelIdentityWrap = "crypt-vault v1 identity"
)

const (
	keySize    = 32
	saltSize   = 32
	macSize    = 32
	fileIDSize = 16
	xNonceSize = chacha20poly1305.NonceSizeX
	tagSize    = chacha20poly1305.Overhead
)

func randomBytes(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic("crypt-vault: system random generator failed: " + err.Error())
	}
	return b
}

func deriveKey(secret, salt []byte, info string) []byte {
	k, err := hkdf.Key(sha256.New, secret, salt, info, keySize)
	if err != nil {
		panic("crypt-vault: hkdf: " + err.Error())
	}
	return k
}

func headerMACKey(dek []byte) []byte { return deriveKey(dek, nil, labelHeaderMAC) }

func indexKey(dek, indexSalt, headerMAC []byte) []byte {
	return deriveKey(dek, indexSalt, labelIndex+string(headerMAC))
}

func fileKey(dek []byte, id [fileIDSize]byte) []byte {
	return deriveKey(dek, id[:], labelFile)
}

func computeMAC(key, data []byte) []byte {
	m := hmac.New(sha256.New, key)
	_, _ = m.Write(data) // a hash never returns an error
	return m.Sum(nil)
}

// seal encrypts a small secret (a key) with XChaCha20-Poly1305 under a random nonce.
func seal(kek, plaintext, ad []byte) (nonce, ct []byte) {
	aead, err := chacha20poly1305.NewX(kek)
	if err != nil {
		panic(err)
	}
	nonce = randomBytes(xNonceSize)
	return nonce, aead.Seal(nil, nonce, plaintext, ad)
}

var errAuth = errors.New("authentication failed")

func open(kek, nonce, ct, ad []byte) ([]byte, error) {
	aead, err := chacha20poly1305.NewX(kek)
	if err != nil {
		return nil, err
	}
	pt, err := aead.Open(nil, nonce, ct, ad)
	if err != nil {
		return nil, errAuth
	}
	return pt, nil
}

func wipe(b []byte) { clear(b) }
