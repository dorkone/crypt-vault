package vault

import (
	"bytes"
	"crypto/hmac"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"time"
)

// See FORMAT.md for the byte-level specification.

const (
	magic         = "CVAULT\x00\x00"
	formatVersion = 1                  // stays 1 until the first release; bump only for released formats
	prefixSize    = len(magic) + 2 + 1 // magic, version, lock type
	kdfParamsSize = 9
	wrappedSize   = keySize + tagSize // a DEK sealed with an AEAD
	xwingEncSize  = 1120              // HPKE MLKEM768-X25519 encapsulated key
	stanzaSize    = xwingEncSize + wrappedSize
	maxRecipients = 255
	trailerMagic  = "CVAULTIX"
	trailerSize   = 8 + 8 + saltSize + 8
	maxIndexSize  = 256 << 20
	minEntrySize  = 2 + 1 + 4 + 8 + 8 + fileIDSize + 8 + 32
)

// LockType is how a vault is locked. Every vault has exactly one lock.
type LockType uint8

const (
	LockPassphrase LockType = 1
	LockKeyfile    LockType = 2
	LockPublicKey  LockType = 3
)

func (t LockType) String() string {
	switch t {
	case LockPassphrase:
		return "passphrase"
	case LockKeyfile:
		return "keyfile"
	case LockPublicKey:
		return "public keys"
	}
	return fmt.Sprintf("unknown lock %d", uint8(t))
}

// Phrase returns the lock type as it reads in a sentence: "locked with ...".
func (t LockType) Phrase() string {
	switch t {
	case LockPassphrase:
		return "a passphrase"
	case LockKeyfile:
		return "a keyfile"
	}
	return t.String()
}

// wbuf builds a byte string. Appending to a slice cannot fail, so unlike the
// io.Writer methods of bytes.Buffer there are no errors to ignore.
type wbuf struct{ b []byte }

func (w *wbuf) u8(v uint8)       { w.b = append(w.b, v) }
func (w *wbuf) u16(v uint16)     { w.b = binary.LittleEndian.AppendUint16(w.b, v) }
func (w *wbuf) u32(v uint32)     { w.b = binary.LittleEndian.AppendUint32(w.b, v) }
func (w *wbuf) u64(v uint64)     { w.b = binary.LittleEndian.AppendUint64(w.b, v) }
func (w *wbuf) put(b []byte)     { w.b = append(w.b, b...) }
func (w *wbuf) str(s string)     { w.b = append(w.b, s...) }
func (w *wbuf) Bytes() []byte    { return w.b }
func (w *wbuf) bytes16(b []byte) { w.u16(uint16(len(b))); w.put(b) }

type rbuf struct {
	b   []byte
	err error
}

var errMalformed = errors.New("malformed vault file")

func (r *rbuf) take(n int) []byte {
	if r.err != nil || n < 0 || n > len(r.b) {
		r.err = errMalformed
		return make([]byte, min(max(n, 0), 64)) // enough for fixed-size reads; never attacker-sized
	}
	v := r.b[:n]
	r.b = r.b[n:]
	return v
}
func (r *rbuf) u8() uint8   { return r.take(1)[0] }
func (r *rbuf) u16() uint16 { return binary.LittleEndian.Uint16(r.take(2)) }
func (r *rbuf) u32() uint32 { return binary.LittleEndian.Uint32(r.take(4)) }
func (r *rbuf) u64() uint64 { return binary.LittleEndian.Uint64(r.take(8)) }
func (r *rbuf) bytes16() []byte {
	n := int(r.u16())
	return bytes.Clone(r.take(n))
}

// header is the plaintext start of a vault file: the vault's one lock, which
// holds the master key (DEK) in wrapped form, and a MAC over the whole header.
type header struct {
	Lock    LockType
	KDF     KDFParams // passphrase lock
	Salt    []byte    // passphrase and keyfile locks
	Nonce   []byte    // passphrase and keyfile locks
	Wrapped []byte    // passphrase and keyfile locks: the DEK sealed with XChaCha20-Poly1305
	Stanzas []stanza  // public-key lock: one per recipient
	MAC     []byte
	Raw     []byte // encoded bytes including MAC
}

// stanza is the DEK encrypted to one recipient with HPKE.
type stanza struct{ Enc, CT []byte }

// wrapAD is the associated data for a symmetric lock's wrapped DEK: every
// header byte before the nonce.
func (h *header) wrapAD() []byte {
	n := prefixSize + saltSize
	if h.Lock == LockPassphrase {
		n += kdfParamsSize
	}
	return h.Raw[:n]
}

// newHeader locks dek with l and returns the encoded header with its MAC.
func newHeader(l Lock, dek []byte) (*header, error) {
	if err := l.validate(); err != nil {
		return nil, err
	}
	h := &header{Lock: l.Type}
	var w wbuf
	w.str(magic)
	w.u16(formatVersion)
	w.u8(uint8(l.Type))
	switch l.Type {
	case LockPassphrase, LockKeyfile:
		secret := l.Keyfile
		if l.Type == LockPassphrase {
			h.KDF = l.KDF
			w.put(kdfBytes(l.KDF))
			secret = l.Passphrase
		}
		h.Salt = randomBytes(saltSize)
		w.put(h.Salt)
		kek, err := symmetricKEK(l.Type, secret, h.Salt, l.KDF)
		if err != nil {
			return nil, err
		}
		h.Nonce, h.Wrapped = seal(kek, dek, w.Bytes())
		wipe(kek)
		w.put(h.Nonce)
		w.put(h.Wrapped)
	case LockPublicKey:
		w.u8(uint8(len(l.Recipients)))
		for _, r := range l.Recipients {
			enc, ct, err := wrapForRecipient(r, dek)
			if err != nil {
				return nil, err
			}
			if len(enc) != xwingEncSize || len(ct) != wrappedSize {
				return nil, errors.New("unexpected HPKE output size")
			}
			h.Stanzas = append(h.Stanzas, stanza{Enc: enc, CT: ct})
			w.put(enc)
			w.put(ct)
		}
	}
	k := headerMACKey(dek)
	h.MAC = computeMAC(k, w.Bytes())
	wipe(k)
	w.put(h.MAC)
	h.Raw = bytes.Clone(w.Bytes())
	return h, nil
}

// symmetricKEK derives the key that wraps the DEK in a passphrase lock
// (Argon2id) or a keyfile lock (HKDF of the keyfile material).
func symmetricKEK(t LockType, secret, salt []byte, p KDFParams) ([]byte, error) {
	if t == LockPassphrase {
		return argon2Key(secret, salt, p)
	}
	return deriveKey(secret, salt, labelKeyfile), nil
}

// ErrNotVault is returned for files that are not crypt-vault files.
var ErrNotVault = errors.New("not a crypt-vault file")

func readHeader(r io.Reader) (*header, error) {
	var raw bytes.Buffer
	tr := io.TeeReader(r, &raw)
	read := func(n int) ([]byte, error) {
		b := make([]byte, n)
		if _, err := io.ReadFull(tr, b); err != nil {
			return nil, errMalformed
		}
		return b, nil
	}
	pre := make([]byte, prefixSize)
	if _, err := io.ReadFull(tr, pre); err != nil || string(pre[:len(magic)]) != magic {
		return nil, ErrNotVault
	}
	if v := binary.LittleEndian.Uint16(pre[len(magic):]); v != formatVersion {
		return nil, fmt.Errorf("unsupported vault format version %d (this build reads version %d)", v, formatVersion)
	}
	h := &header{Lock: LockType(pre[prefixSize-1])}
	switch h.Lock {
	case LockPassphrase, LockKeyfile:
		if h.Lock == LockPassphrase {
			b, err := read(kdfParamsSize)
			if err != nil {
				return nil, err
			}
			h.KDF = parseKDFBytes(b)
		}
		var err error
		if h.Salt, err = read(saltSize); err != nil {
			return nil, err
		}
		if h.Nonce, err = read(xNonceSize); err != nil {
			return nil, err
		}
		if h.Wrapped, err = read(wrappedSize); err != nil {
			return nil, err
		}
	case LockPublicKey:
		n, err := read(1)
		if err != nil {
			return nil, err
		}
		if n[0] == 0 {
			return nil, errMalformed
		}
		for range int(n[0]) {
			b, err := read(stanzaSize)
			if err != nil {
				return nil, err
			}
			h.Stanzas = append(h.Stanzas, stanza{Enc: b[:xwingEncSize], CT: b[xwingEncSize:]})
		}
	default:
		return nil, fmt.Errorf("unsupported lock type %d (made by a newer crypt-vault?)", pre[prefixSize-1])
	}
	var err error
	if h.MAC, err = read(macSize); err != nil {
		return nil, err
	}
	h.Raw = raw.Bytes()
	return h, nil
}

func (h *header) verify(dek []byte) bool {
	k := headerMACKey(dek)
	defer wipe(k)
	return hmac.Equal(computeMAC(k, h.Raw[:len(h.Raw)-macSize]), h.MAC)
}

type trailer struct {
	IndexOffset int64
	IndexLength int64
	IndexSalt   []byte
}

func (t *trailer) encode() []byte {
	var w wbuf
	w.u64(uint64(t.IndexOffset))
	w.u64(uint64(t.IndexLength))
	w.put(t.IndexSalt)
	w.str(trailerMagic)
	return w.Bytes()
}

func decodeTrailer(b []byte) (*trailer, error) {
	if len(b) != trailerSize || string(b[trailerSize-8:]) != trailerMagic {
		return nil, errors.New("vault file is truncated or its trailer is damaged")
	}
	r := &rbuf{b: b}
	return &trailer{
		IndexOffset: int64(r.u64()),
		IndexLength: int64(r.u64()),
		IndexSalt:   bytes.Clone(r.take(saltSize)),
	}, nil
}

// ---- index ----

// EntryType distinguishes files from directories.
type EntryType uint8

const (
	TypeFile EntryType = 0
	TypeDir  EntryType = 1
)

// Entry describes one file or directory stored in a vault.
type Entry struct {
	Path    string // slash-separated, relative, e.g. "docs/report.pdf"
	Type    EntryType
	Mode    fs.FileMode // permission bits only
	ModTime time.Time
	Size    int64    // original (plaintext) size
	SHA256  [32]byte // of the original contents

	id     [fileIDSize]byte
	offset int64
	stored int64 // ciphertext length, always encryptedSize(Size)
}

func (e *Entry) IsDir() bool { return e.Type == TypeDir }

func encodeIndex(entries []*Entry) []byte {
	var w wbuf
	w.u32(uint32(len(entries)))
	for _, e := range entries {
		w.bytes16([]byte(e.Path))
		w.u8(uint8(e.Type))
		w.u32(uint32(e.Mode.Perm()))
		w.u64(uint64(e.ModTime.UnixNano()))
		w.u64(uint64(e.Size))
		w.put(e.id[:])
		w.u64(uint64(e.offset))
		w.put(e.SHA256[:])
	}
	return w.Bytes()
}

func decodeIndex(b []byte, dataStart, dataEnd int64) ([]*Entry, error) {
	r := &rbuf{b: b}
	n := r.u32()
	if r.err != nil || int64(n) > int64(len(b))/minEntrySize {
		return nil, errMalformed
	}
	entries := make([]*Entry, 0, n)
	seen := make(map[string]bool, n)
	for range n {
		e := &Entry{}
		e.Path = string(r.bytes16())
		e.Type = EntryType(r.u8())
		e.Mode = fs.FileMode(r.u32()).Perm()
		e.ModTime = time.Unix(0, int64(r.u64()))
		e.Size = int64(r.u64())
		copy(e.id[:], r.take(fileIDSize))
		e.offset = int64(r.u64())
		copy(e.SHA256[:], r.take(32))
		if r.err != nil {
			return nil, errMalformed
		}
		if !fs.ValidPath(e.Path) || e.Path == "." || seen[e.Path] {
			return nil, fmt.Errorf("index contains an invalid or duplicate path %q", e.Path)
		}
		seen[e.Path] = true
		switch e.Type {
		case TypeFile:
			if e.Size < 0 || e.Size > dataEnd {
				return nil, fmt.Errorf("index entry %q has an invalid size", e.Path)
			}
			e.stored = encryptedSize(e.Size)
			if e.offset < dataStart || e.offset > dataEnd-e.stored {
				return nil, fmt.Errorf("index entry %q points outside the data area", e.Path)
			}
		case TypeDir:
			if e.Size != 0 || e.offset != 0 {
				return nil, fmt.Errorf("index entry %q is malformed", e.Path)
			}
		default:
			return nil, fmt.Errorf("%q has an unsupported entry type", e.Path)
		}
		entries = append(entries, e)
	}
	if len(r.b) != 0 {
		return nil, errMalformed
	}
	return entries, nil
}
