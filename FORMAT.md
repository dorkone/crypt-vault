# crypt-vault file format

> **Draft.** crypt-vault is unreleased and this format may still change. The
> version field stays 1 until the first release; after that, every change to
> the format will increase it.

This document is enough to write an independent decryptor. Keep a copy with
your cold-storage media.

All integers are **little-endian**. `||` is concatenation. Strings in labels
are ASCII without a terminator.

## Primitives

| Purpose                     | Algorithm |
|-----------------------------|-----------|
| File and index encryption   | ChaCha20-Poly1305 (RFC 8439), STREAM chunking |
| Key wrapping (symmetric)    | XChaCha20-Poly1305, random 24-byte nonce |
| Passphrase hardening        | Argon2id (RFC 9106), parameters stored in the header |
| Key derivation              | HKDF-SHA256 (RFC 5869) |
| Header authentication       | HMAC-SHA256 |
| Public-key encryption       | HPKE (RFC 9180) base mode: KEM MLKEM768-X25519 (X-Wing, `0x647a`), KDF HKDF-SHA256 (`0x0001`), AEAD ChaCha20-Poly1305 (`0x0003`) |
| Content hash                | SHA-256 of each original file |

Every vault has a random 32-byte master key, the **DEK**, and exactly one
**lock** that protects it: a passphrase, a keyfile, or a set of public keys.
Everything else is derived from the DEK:

```
K_mac   = HKDF(ikm=DEK, salt=none,       info="crypt-vault v1 header mac")
K_index = HKDF(ikm=DEK, salt=index_salt, info="crypt-vault v1 index" || header_mac)
K_file  = HKDF(ikm=DEK, salt=file_id,    info="crypt-vault v1 file")
```

All HKDF outputs are 32 bytes. A fresh `index_salt` is chosen on every write,
and a fresh 16-byte `file_id` for every stored file, so no key ever encrypts
two different streams.

## File layout

```
header | file data blobs ... | index blob | trailer
```

### Header

```
magic      8 bytes  "CVAULT\0\0"
version    u16      1
lock       u8       1 = passphrase, 2 = keyfile, 3 = public keys
lock body           depends on lock, below
mac        32 bytes HMAC-SHA256(K_mac, every header byte before mac)
```

Readers must reject any other version or lock value, and must verify `mac`
after recovering the DEK, rejecting the file if it does not match.

### Lock bodies

All sizes are fixed, so the header length follows from the lock type (and,
for public keys, the recipient count).

**1 — passphrase**

```
params     9 bytes  memory_kib u32 || time u32 || parallelism u8
salt       32 bytes
nonce      24 bytes
wrapped    48 bytes
```

**2 — keyfile**

```
salt       32 bytes
nonce      24 bytes
wrapped    48 bytes
```

For both, `wrapped = XChaCha20-Poly1305-Seal(KEK, nonce, DEK, AD)` where `AD`
is every header byte before `nonce` (magic, version, lock, [params], salt):

* passphrase: `KEK = Argon2id(P, salt, t=time, m=memory_kib, p=parallelism, 32 bytes)`
* keyfile: `KEK = HKDF(ikm=KF, salt, info="crypt-vault v1 keyfile")`

**3 — public keys**

```
count      u8       1..255
stanzas    count × { enc 1120 bytes, ct 48 bytes }
```

Each stanza is the DEK encrypted to one recipient with HPKE (RFC 9180) base
mode, suite MLKEM768-X25519 / HKDF-SHA256 / ChaCha20-Poly1305:
`DEK = HPKE.Open(enc, sk, info="crypt-vault v1 recipient", aad=empty, ct)`.
A reader tries its private key on each stanza. Stanzas carry no recipient
identifier; the header MAC covers all of them.

Definitions:

* `P` is the passphrase as UTF-8, normalized to Unicode NFC.
* `KF` (keyfile material) = SHA-512 of the keyfile's bytes. Exception: if the
  file, ignoring leading whitespace, starts with `CVAULT-KEY-1` (such files
  must be at most 8 KiB), the rest is decoded as a printable key: drop all
  Unicode whitespace and `-`, upper-case ASCII letters, map
  `0→O 1→I 8→B`, base32-decode (RFC 4648, no padding) to 34 bytes =
  32-byte key || first 2 bytes of SHA-256(key). Then `KF = SHA-512(key)`.
* Argon2id is version 0x13 with no secret or associated data. Readers refuse
  parameters outside 8 MiB ≤ m ≤ 16 GiB, 1 ≤ t ≤ 100, 1 ≤ p ≤ 4 rather than
  run them.

### STREAM encryption (file data and index)

Plaintext is split into 64 KiB (65536-byte) chunks. Chunk *i* (from 0) is
sealed with ChaCha20-Poly1305 under the stream key and the 12-byte nonce

```
nonce = 0x00 0x00 0x00 || u64_big_endian(i) || last
```

where `last` is 0x01 for the final chunk and 0x00 otherwise. There is no
associated data. Every chunk except the last holds exactly 65536 bytes; the
last holds 1..65536 bytes, or 0 bytes only when the whole plaintext is empty.
The ciphertext length is therefore `n + 16 × max(1, ceil(n / 65536))`.

### File data blobs

Each file entry's blob is the STREAM encryption, under `K_file`, of the
file's contents (nothing is compressed). Blobs are stored back to back after
the header, in no particular order. The index gives each blob's offset; its
length follows from the file's size: `size + 16 × max(1, ceil(size / 65536))`.

### Trailer (last 56 bytes of the file)

```
index_offset u64
index_length u64
index_salt   32 bytes
magic        8 bytes "CVAULTIX"
```

`index_offset + index_length` equals the file size minus 56.

### Index

The index blob is the STREAM encryption, under `K_index`, of:

```
count     u32
entries   count × entry, back to back
```

Each entry, fields in this order:

```
path_len  u16
path      UTF-8, slash-separated, relative, no "." or ".." elements
type      u8        0 = file, 1 = directory
mode      u32       permission bits (e.g. 0o644)
mtime     i64       Unix time in nanoseconds
size      u64       original size in bytes (0 for directories)
file_id   16 bytes  (zero for directories)
offset    u64       blob position in the vault file (0 for directories)
sha256    32 bytes  SHA-256 of the original contents (zero for directories)
```

Parent directories are implied by paths and need no entry of their own.
Readers must reject: absolute paths, `.` or `..` elements, duplicate paths,
blobs that extend outside the area between the header and the index, and any
bytes left over after the last entry. They must verify each file's size and
SHA-256 after decryption.

## Opening a vault (summary)

1. Parse the header. Using the secret that matches its lock, derive the KEK
   and unwrap the DEK (or HPKE-open a stanza).
2. Check the header MAC with `K_mac`.
3. Read the trailer, derive `K_index`, decrypt and parse the index.
4. For each file, derive `K_file`, decrypt its blob, and compare size and
   SHA-256.

## Identity and public key encodings

* Public key: `cvault-pk1-` + base64url-unpadded(pk || first 4 bytes of
  SHA-256(pk)), where pk is the 1216-byte HPKE MLKEM768-X25519 public key.
* Private key: `CVAULT-SK1-` + base64url-unpadded(seed || 4-byte checksum),
  where seed is the 32-byte HPKE MLKEM768-X25519 private key.
* Protected private key: `CVAULT-ESK1-` + base64url-unpadded(blob || 4-byte
  checksum) with `blob = params(9) || salt(32) || nonce(24) || ct(48)`,
  `ct = XChaCha20-Poly1305(Argon2id(P, salt, params), nonce, seed,
  AD = "crypt-vault v1 identity" || params || salt)`.
* Fingerprint: first 10 bytes of SHA-256(pk), base32, shown as 4 groups of 4.
