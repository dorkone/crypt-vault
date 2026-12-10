package vault

import (
	"bufio"
	"bytes"
	"crypto/hpke"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Public-key encryption uses HPKE (RFC 9180) with the hybrid post-quantum KEM
// ML-KEM-768 + X25519 ("X-Wing"), HKDF-SHA256 and ChaCha20-Poly1305. The
// hybrid stays secure as long as either ML-KEM or X25519 remains unbroken.

const (
	pubPrefix  = "cvault-pk1-"
	secPrefix  = "CVAULT-SK1-"
	esecPrefix = "CVAULT-ESK1-"
)

var b64 = base64.RawURLEncoding

func hpkeSuite() (hpke.KEM, hpke.KDF, hpke.AEAD) {
	return hpke.MLKEM768X25519(), hpke.HKDFSHA256(), hpke.ChaCha20Poly1305()
}

// Identity is a private key that can open vaults encrypted to its Recipient.
type Identity struct {
	sk hpke.PrivateKey
}

// Recipient is a public key that vaults can be encrypted to.
type Recipient struct {
	pk hpke.PublicKey
}

// GenerateIdentity creates a new post-quantum hybrid key pair.
func GenerateIdentity() (*Identity, error) {
	kem, _, _ := hpkeSuite()
	sk, err := kem.GenerateKey()
	if err != nil {
		return nil, err
	}
	return &Identity{sk: sk}, nil
}

func (id *Identity) Recipient() *Recipient { return &Recipient{pk: id.sk.PublicKey()} }

func checksum(b []byte) []byte {
	s := sha256.Sum256(b)
	return s[:4]
}

func decodeChecked(s, prefix string) ([]byte, error) {
	raw, err := b64.DecodeString(strings.TrimPrefix(s, prefix))
	if err != nil || len(raw) < 5 {
		return nil, errors.New("malformed key (truncated or altered while copying?)")
	}
	body, sum := raw[:len(raw)-4], raw[len(raw)-4:]
	if !bytes.Equal(checksum(body), sum) {
		return nil, errors.New("key checksum mismatch (truncated or altered while copying?)")
	}
	return body, nil
}

// String encodes the public key for sharing.
func (r *Recipient) String() string {
	pk := r.pk.Bytes()
	return pubPrefix + b64.EncodeToString(append(pk, checksum(pk)...))
}

// Fingerprint is a short hash of the public key for verifying it out of band
// (read it to each other over a call before trusting a key received online).
func (r *Recipient) Fingerprint() string {
	sum := sha256.Sum256(r.pk.Bytes())
	s := b32.EncodeToString(sum[:10])
	return s[0:4] + "-" + s[4:8] + "-" + s[8:12] + "-" + s[12:16]
}

// ParseRecipient decodes a public key produced by Recipient.String.
func ParseRecipient(s string) (*Recipient, error) {
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, pubPrefix) {
		return nil, fmt.Errorf("not a crypt-vault public key (expected %q prefix)", pubPrefix)
	}
	body, err := decodeChecked(s, pubPrefix)
	if err != nil {
		return nil, err
	}
	kem, _, _ := hpkeSuite()
	pk, err := kem.NewPublicKey(body)
	if err != nil {
		return nil, fmt.Errorf("invalid public key: %w", err)
	}
	return &Recipient{pk: pk}, nil
}

// ParseRecipients reads public keys, one per line. Blank lines and anything
// after '#' are ignored, so a team file can carry names as comments.
func ParseRecipients(text string) ([]*Recipient, error) {
	var out []*Recipient
	sc := bufio.NewScanner(strings.NewReader(text))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	line := 0
	for sc.Scan() {
		line++
		l := sc.Text()
		if i := strings.IndexByte(l, '#'); i >= 0 {
			l = l[:i]
		}
		fields := strings.Fields(l)
		if len(fields) == 0 {
			continue
		}
		r, err := ParseRecipient(fields[0])
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", line, err)
		}
		out = append(out, r)
	}
	return out, sc.Err()
}

// seed returns a copy of the 32-byte private seed (safe to wipe; the hpke
// package returns its internal slice).
func (id *Identity) seed() ([]byte, error) {
	b, err := id.sk.Bytes()
	return bytes.Clone(b), err
}

func identityFromSeed(seed []byte) (*Identity, error) {
	kem, _, _ := hpkeSuite()
	sk, err := kem.NewPrivateKey(seed)
	if err != nil {
		return nil, fmt.Errorf("invalid private key: %w", err)
	}
	return &Identity{sk: sk}, nil
}

// encodeIdentity serializes the private key. With a passphrase it is
// encrypted using Argon2id with kdf; with an empty passphrase it is stored in
// the clear (protect the file some other way).
func encodeIdentity(id *Identity, passphrase []byte, kdf KDFParams) (string, error) {
	seed, err := id.seed()
	if err != nil {
		return "", err
	}
	defer wipe(seed)
	if len(passphrase) == 0 {
		return secPrefix + b64.EncodeToString(append(seed, checksum(seed)...)), nil
	}
	salt := randomBytes(saltSize)
	kek, err := argon2Key(passphrase, salt, kdf)
	if err != nil {
		return "", err
	}
	defer wipe(kek)
	params := kdfBytes(kdf)
	ad := append(append([]byte(labelIdentityWrap), params...), salt...)
	nonce, ct := seal(kek, seed, ad)
	blob := append(append(append(params, salt...), nonce...), ct...)
	return esecPrefix + b64.EncodeToString(append(blob, checksum(blob)...)), nil
}

func kdfBytes(p KDFParams) []byte {
	b := make([]byte, 9)
	binary.LittleEndian.PutUint32(b[0:4], p.MemoryKiB)
	binary.LittleEndian.PutUint32(b[4:8], p.Time)
	b[8] = p.Threads
	return b
}

func parseKDFBytes(b []byte) KDFParams {
	return KDFParams{
		MemoryKiB: binary.LittleEndian.Uint32(b[0:4]),
		Time:      binary.LittleEndian.Uint32(b[4:8]),
		Threads:   b[8],
	}
}

// protectedSize is the length of a protected key's blob: Argon2id params,
// salt, nonce, and the encrypted 32-byte seed.
const protectedSize = 9 + saltSize + xNonceSize + keySize + tagSize

// ErrPassphraseRequired is returned when a protected identity is loaded
// without a passphrase callback.
var ErrPassphraseRequired = errors.New("identity is passphrase-protected")

// ErrWrongPassphrase is returned when an identity passphrase is incorrect.
var ErrWrongPassphrase = errors.New("wrong passphrase")

// secretLine finds and decodes the private key line of an identity file.
func secretLine(data []byte) (prefix string, blob []byte, err error) {
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		l := strings.TrimSpace(sc.Text())
		for _, p := range []string{secPrefix, esecPrefix} {
			if strings.HasPrefix(l, p) {
				blob, err := decodeChecked(l, p)
				if err == nil && p == esecPrefix && len(blob) != protectedSize {
					err = errors.New("malformed encrypted identity")
				}
				return p, blob, err
			}
		}
	}
	return "", nil, errors.New("no crypt-vault private key found in file")
}

// ParseIdentity decodes an identity file's contents. passphrase is called
// only if the key is encrypted.
func ParseIdentity(data []byte, passphrase func() ([]byte, error)) (*Identity, error) {
	prefix, blob, err := secretLine(data)
	if err != nil {
		return nil, err
	}
	defer wipe(blob)
	if prefix == secPrefix {
		return identityFromSeed(blob)
	}
	if passphrase == nil {
		return nil, ErrPassphraseRequired
	}
	pw, err := passphrase()
	if err != nil {
		return nil, err
	}
	defer wipe(pw)
	params, salt := blob[:9], blob[9:9+saltSize]
	nonce, ct := blob[9+saltSize:9+saltSize+xNonceSize], blob[9+saltSize+xNonceSize:]
	kek, err := argon2Key(pw, salt, parseKDFBytes(params))
	if err != nil {
		return nil, err
	}
	defer wipe(kek)
	ad := append(append([]byte(labelIdentityWrap), params...), salt...)
	seed, err := open(kek, nonce, ct, ad)
	if err != nil {
		return nil, ErrWrongPassphrase
	}
	defer wipe(seed)
	return identityFromSeed(seed)
}

// IdentityProtection reports whether the private key in an identity file is
// passphrase-protected and, if it is, its Argon2id settings. No passphrase
// is needed.
func IdentityProtection(data []byte) (kdf KDFParams, protected bool, err error) {
	prefix, blob, err := secretLine(data)
	if err != nil {
		return KDFParams{}, false, err
	}
	defer wipe(blob)
	if prefix == secPrefix {
		return KDFParams{}, false, nil
	}
	return parseKDFBytes(blob[:9]), true, nil
}

// LoadIdentity reads an identity file.
func LoadIdentity(path string, passphrase func() ([]byte, error)) (*Identity, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	id, err := ParseIdentity(data, passphrase)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return id, nil
}

const createdComment = "# Created: "

// identityFile renders a complete identity file with explanatory comments.
func identityFile(id *Identity, passphrase []byte, kdf KDFParams, created time.Time) ([]byte, error) {
	enc, err := encodeIdentity(id, passphrase, kdf)
	if err != nil {
		return nil, err
	}
	r := id.Recipient()
	protection := "# NOT passphrase-protected."
	if len(passphrase) > 0 {
		protection = "# Protected with a passphrase."
	}
	lines := []string{
		"# crypt-vault identity (private key). KEEP THIS FILE SECRET.",
		"# Algorithm: ML-KEM-768 + X25519 hybrid (post-quantum), HPKE",
		createdComment + created.UTC().Format(time.RFC3339),
		protection,
		"# Fingerprint: " + r.Fingerprint(),
		"# Public key: " + r.String(),
		enc,
	}
	return []byte(strings.Join(lines, "\n") + "\n"), nil
}

// identityCreated returns the creation date recorded in an identity file.
func identityCreated(data []byte) (time.Time, bool) {
	for l := range strings.Lines(string(data)) {
		if s, ok := strings.CutPrefix(strings.TrimSpace(l), createdComment); ok {
			t, err := time.Parse(time.RFC3339, s)
			return t, err == nil
		}
	}
	return time.Time{}, false
}

// SaveIdentity writes id to an identity file that only its owner can read.
// The private key is protected with passphrase, or stored unencrypted when
// passphrase is empty. The new contents are read back and checked before
// anything is written.
//
// Without replace, an existing file is never overwritten. With replace (to
// change the passphrase), path must already hold this same key: the file is
// replaced atomically and keeps its creation date.
func SaveIdentity(path string, id *Identity, passphrase []byte, kdf KDFParams, replace bool) error {
	if strings.EqualFold(filepath.Ext(path), ".pub") {
		return errors.New("a private key file can't end in .pub: the public key is saved under that name")
	}
	created := time.Now()
	if replace {
		// Replace the file a symbolic link points to, not the link.
		p, err := filepath.EvalSymlinks(path)
		if err != nil {
			return err
		}
		path = p
		old, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if r, err := RecipientFromIdentityFile(old); err == nil && r.String() != id.Recipient().String() {
			return fmt.Errorf("%s holds a different key", path)
		}
		if t, ok := identityCreated(old); ok {
			created = t
		}
	}
	data, err := identityFile(id, passphrase, kdf, created)
	if err != nil {
		return err
	}
	// A key file that doesn't load would lock its owner out of every vault
	// sent to them, so check it before it replaces anything.
	back, err := ParseIdentity(data, func() ([]byte, error) { return bytes.Clone(passphrase), nil })
	if err != nil || back.Recipient().String() != id.Recipient().String() {
		return errors.New("the private key did not read back correctly; nothing was written")
	}
	if !replace {
		return writeNewFile(path, data)
	}
	return replaceFile(path, data)
}

// writeNewFile creates path with owner-only permissions, never overwriting.
func writeNewFile(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, os.ErrExist) {
		return fmt.Errorf("%s already exists; refusing to overwrite a private key", path)
	}
	if err != nil {
		return err
	}
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(path) // don't leave a partial key file behind
	}
	return err
}

// replaceFile atomically replaces path with an owner-only file.
func replaceFile(path string, data []byte) (err error) {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	defer func() {
		if err != nil { // clean up; the original error is what matters
			_ = tmp.Close()
			_ = os.Remove(tmp.Name())
		}
	}()
	if err = tmp.Chmod(0o600); err != nil {
		return err
	}
	if _, err = tmp.Write(data); err != nil {
		return err
	}
	if err = tmp.Sync(); err != nil {
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	if err = renameRetry(tmp.Name(), path); err != nil {
		return err
	}
	syncDir(dir)
	return nil
}

// PublicKeyPath is where the public key is saved next to an identity file.
func PublicKeyPath(identityPath string) string {
	return strings.TrimSuffix(identityPath, filepath.Ext(identityPath)) + ".pub"
}

// PublicKeyFile renders a .pub file for sharing.
func PublicKeyFile(r *Recipient) []byte {
	return fmt.Appendf(nil, "# crypt-vault public key, fingerprint %s\n%s\n", r.Fingerprint(), r)
}

// RecipientFromIdentityFile extracts the public key from an identity file
// without needing its passphrase (it is stored in a comment).
func RecipientFromIdentityFile(data []byte) (*Recipient, error) {
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		l := strings.TrimSpace(sc.Text())
		if i := strings.Index(l, pubPrefix); strings.HasPrefix(l, "#") && i >= 0 {
			return ParseRecipient(l[i:])
		}
	}
	return nil, errors.New("no public key found in identity file")
}

// ---- public-key lock: the DEK encrypted to each recipient ----

func wrapForRecipient(r *Recipient, dek []byte) (enc, ct []byte, err error) {
	_, kdf, aead := hpkeSuite()
	enc, s, err := hpke.NewSender(r.pk, kdf, aead, []byte(labelRecipient))
	if err != nil {
		return nil, nil, err
	}
	ct, err = s.Seal(nil, dek)
	return enc, ct, err
}

func (id *Identity) unwrap(enc, ct []byte) ([]byte, error) {
	_, kdf, aead := hpkeSuite()
	r, err := hpke.NewRecipient(enc, id.sk, kdf, aead, []byte(labelRecipient))
	if err != nil {
		return nil, err
	}
	return r.Open(nil, ct)
}
