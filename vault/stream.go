package vault

import (
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"io"

	"golang.org/x/crypto/chacha20poly1305"
)

// Chunked authenticated encryption (the STREAM construction, as used by age):
// plaintext is split into 64 KiB chunks, each sealed with ChaCha20-Poly1305
// under nonce = 11-byte big-endian chunk counter (top 3 bytes always zero) ||
// last-chunk flag byte.
// Reordering, dropping, or truncating chunks is detected. Every key used with
// this construction is unique (derived from a random salt or file ID), so
// counter nonces never repeat under one key.

const (
	chunkSize    = 64 << 10
	encChunkSize = chunkSize + tagSize
)

// ErrCorrupt reports that ciphertext failed authentication or is malformed.
var ErrCorrupt = errors.New("data is corrupted or has been tampered with")

func setNonce(nonce *[chacha20poly1305.NonceSize]byte, ctr uint64, last bool) {
	clear(nonce[:])
	binary.BigEndian.PutUint64(nonce[3:11], ctr)
	if last {
		nonce[11] = 1
	}
}

// encryptedSize returns the ciphertext length for a plaintext of n bytes.
func encryptedSize(n int64) int64 {
	chunks := (n + chunkSize - 1) / chunkSize
	if chunks == 0 {
		chunks = 1
	}
	return n + chunks*tagSize
}

type streamWriter struct {
	aead    cipher.AEAD
	dst     io.Writer
	buf     []byte
	out     []byte
	nonce   [chacha20poly1305.NonceSize]byte
	ctr     uint64
	written int64
	closed  bool
}

func newStreamWriter(key []byte, dst io.Writer) *streamWriter {
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		panic(err)
	}
	return &streamWriter{
		aead: aead,
		dst:  dst,
		buf:  make([]byte, 0, chunkSize),
		out:  make([]byte, 0, encChunkSize),
	}
}

func (w *streamWriter) Write(p []byte) (int, error) {
	if w.closed {
		return 0, errors.New("write to closed stream")
	}
	n := 0
	for len(p) > 0 {
		// Only flush a full chunk once more data arrives, so the final chunk
		// is always sealed by Close with the last-chunk flag set.
		if len(w.buf) == chunkSize {
			if err := w.flush(false); err != nil {
				return n, err
			}
		}
		k := min(chunkSize-len(w.buf), len(p))
		w.buf = append(w.buf, p[:k]...)
		p = p[k:]
		n += k
	}
	return n, nil
}

func (w *streamWriter) flush(last bool) error {
	if w.ctr == 1<<64-1 {
		return errors.New("stream too large")
	}
	setNonce(&w.nonce, w.ctr, last)
	w.out = w.aead.Seal(w.out[:0], w.nonce[:], w.buf, nil)
	n, err := w.dst.Write(w.out)
	w.written += int64(n)
	if err != nil {
		return err
	}
	w.ctr++
	clear(w.buf)
	w.buf = w.buf[:0]
	return nil
}

// Close seals the final chunk. It does not close the underlying writer.
func (w *streamWriter) Close() error {
	if w.closed {
		return nil
	}
	w.closed = true
	return w.flush(true)
}

type streamReader struct {
	aead      cipher.AEAD
	src       io.Reader
	remaining int64
	nonce     [chacha20poly1305.NonceSize]byte
	ctr       uint64
	cbuf      []byte
	plain     []byte
	done      bool
	err       error
}

// newStreamReader decrypts exactly size bytes of ciphertext from src.
func newStreamReader(key []byte, src io.Reader, size int64) *streamReader {
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		panic(err)
	}
	return &streamReader{aead: aead, src: src, remaining: size, cbuf: make([]byte, encChunkSize)}
}

func (r *streamReader) Read(p []byte) (int, error) {
	for len(r.plain) == 0 {
		if r.err != nil {
			return 0, r.err
		}
		if r.done {
			return 0, io.EOF
		}
		r.err = r.next()
	}
	n := copy(p, r.plain)
	r.plain = r.plain[n:]
	return n, nil
}

func (r *streamReader) next() error {
	size := min(r.remaining, encChunkSize)
	last := size == r.remaining
	if size < tagSize || (last && size == tagSize && r.ctr > 0) {
		return ErrCorrupt
	}
	c := r.cbuf[:size]
	if _, err := io.ReadFull(r.src, c); err != nil {
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			return ErrCorrupt
		}
		return err
	}
	setNonce(&r.nonce, r.ctr, last)
	pt, err := r.aead.Open(c[:0], r.nonce[:], c, nil)
	if err != nil {
		return ErrCorrupt
	}
	r.plain = pt
	r.remaining -= size
	r.ctr++
	r.done = last
	return nil
}
