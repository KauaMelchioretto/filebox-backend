package crypto

import (
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"

	"github.com/KauaMelchioretto/filebox-backend/internal/app"
	"github.com/KauaMelchioretto/filebox-backend/internal/domain"
)

const (
	// streamMagic starts every sealed stream and every frame's AAD.
	streamMagic = "FBX1"
	// noncePrefixLen is the size of the random nonce prefix in the stream header.
	noncePrefixLen = 7
	// streamHeaderLen is magic ‖ nonce prefix.
	streamHeaderLen = len(streamMagic) + noncePrefixLen
	// frameSize is the plaintext size of every frame but the last.
	frameSize = 64 << 10
	// frameHeaderLen is flag ‖ uint32 BE ciphertext length.
	frameHeaderLen = 5
	// maxFrameCiphertext is the largest ciphertext‖tag a frame carries.
	maxFrameCiphertext = frameSize + gcmTagLen
	// flagMore and flagLast mark a frame as followed by more frames or as the final one.
	flagMore = 0x00
	flagLast = 0x01
	// docInfoPrefix is followed by the document id in the HKDF info.
	docInfoPrefix = "filebox:doc:v1:"
	// metaAADPrefix is followed by the document id in the sealed metadata's AAD.
	metaAADPrefix = "filebox:meta:v1:"
	// dedupInfo is the HKDF info of the per-user deduplication key.
	dedupInfo = "filebox:dedup:v1"
)

// DedupKey returns HMAC-SHA256(HKDF-SHA256(dek, info "filebox:dedup:v1"), contentSHA256).
// The stream key of a blob is derived from its blob id (the id of the document that wrote
// it), so deduplicated documents read the shared blob with the key of its first document.
func (s *Sealer) DedupKey(dek, contentSHA256 []byte) ([]byte, error) {
	if len(dek) != dataKeyLen {
		return nil, fmt.Errorf("crypto: dedup key: %w: data key must be %d bytes", domain.ErrInvalidInput, dataKeyLen)
	}
	if len(contentSHA256) != sha256.Size {
		return nil, fmt.Errorf("crypto: dedup key: %w: content hash must be %d bytes", domain.ErrInvalidInput, sha256.Size)
	}
	key, err := hkdf.Key(sha256.New, dek, nil, dedupInfo, dataKeyLen)
	if err != nil {
		return nil, fmt.Errorf("crypto: dedup key: %w", err)
	}
	defer clear(key)
	mac := hmac.New(sha256.New, key)
	mac.Write(contentSHA256)
	return mac.Sum(nil), nil
}

// errSealerClosed is returned by writes to a closed seal writer.
var errSealerClosed = errors.New("crypto: write to closed seal writer")

// Sealer implements app.Sealer. Documents are sealed in the FBX1 STREAM format and metadata
// with AES-256-GCM, both under K = HKDF-SHA256(DEK, info = "filebox:doc:v1:" ‖ docID), so a
// blob or sealed metadata only opens for the user and document it was sealed for.
//
// Stream layout: "FBX1" ‖ nonce_prefix(7), then frames of flag(1: 0x00 more, 0x01 last) ‖
// uint32 BE ciphertext length ‖ ciphertext‖tag. Frame i uses nonce
// nonce_prefix ‖ uint32 BE i ‖ flag and AAD "FBX1" ‖ docID. Plaintext frames are 64 KiB except
// the last, which may be shorter or empty; there is exactly one last frame.
//
// A Sealer holds no state and is safe for concurrent use; the readers and writers it returns
// are not.
type Sealer struct{}

var _ app.Sealer = (*Sealer)(nil)

// NewSealer returns a Sealer.
func NewSealer() *Sealer { return &Sealer{} }

// SealWriter writes the stream header to dst and returns a writer that seals everything
// written to it. Close writes the last frame; it does not close dst. A dek that is not 32
// bytes returns an error wrapping domain.ErrInvalidInput.
func (s *Sealer) SealWriter(dst io.Writer, dek []byte, docID string) (io.WriteCloser, error) {
	aead, err := docAEAD(dek, docID)
	if err != nil {
		return nil, err
	}
	prefix, err := randomBytes(noncePrefixLen)
	if err != nil {
		return nil, fmt.Errorf("crypto: seal: %w", err)
	}
	header := make([]byte, 0, streamHeaderLen)
	header = append(header, streamMagic...)
	header = append(header, prefix...)
	if _, err := dst.Write(header); err != nil {
		return nil, fmt.Errorf("crypto: write stream header: %w", err)
	}
	w := &sealWriter{
		dst:  dst,
		aead: aead,
		aad:  streamAAD(docID),
		buf:  make([]byte, 0, frameSize),
		out:  make([]byte, frameHeaderLen+maxFrameCiphertext),
	}
	copy(w.nonce[:noncePrefixLen], prefix)
	return w, nil
}

// OpenReader returns a reader of the plaintext sealed in src. Plaintext is released only
// after its frame authenticates, and the last frame's only once src is known to end right
// after it. Tampering, reordering, truncation, trailing data, a wrong dek or a wrong docID
// fail reads with an error wrapping domain.ErrCorrupt; errors from src are returned wrapped
// as they are. A dek that is not 32 bytes returns an error wrapping domain.ErrInvalidInput.
func (s *Sealer) OpenReader(src io.Reader, dek []byte, docID string) (io.Reader, error) {
	aead, err := docAEAD(dek, docID)
	if err != nil {
		return nil, err
	}
	return &openReader{
		src:   src,
		aead:  aead,
		aad:   streamAAD(docID),
		frame: make([]byte, maxFrameCiphertext),
	}, nil
}

// SealMeta encrypts meta as JSON: nonce(12) ‖ ciphertext‖tag, AAD = "filebox:meta:v1:" ‖ docID.
func (s *Sealer) SealMeta(dek []byte, docID string, meta domain.DocumentMeta) ([]byte, error) {
	aead, err := docAEAD(dek, docID)
	if err != nil {
		return nil, err
	}
	plaintext, err := json.Marshal(meta)
	if err != nil {
		return nil, fmt.Errorf("crypto: encode metadata: %w", err)
	}
	nonce, err := randomBytes(gcmNonceLen)
	if err != nil {
		return nil, fmt.Errorf("crypto: seal metadata: %w", err)
	}
	return aead.Seal(nonce, nonce, plaintext, metaAAD(docID)), nil
}

// OpenMeta reverses SealMeta. Sealed bytes that do not authenticate under dek and docID
// return an error wrapping domain.ErrCorrupt.
func (s *Sealer) OpenMeta(dek []byte, docID string, sealed []byte) (domain.DocumentMeta, error) {
	aead, err := docAEAD(dek, docID)
	if err != nil {
		return domain.DocumentMeta{}, err
	}
	if len(sealed) < gcmNonceLen+gcmTagLen {
		return domain.DocumentMeta{}, corrupt("sealed metadata is too short")
	}
	plaintext, err := aead.Open(nil, sealed[:gcmNonceLen], sealed[gcmNonceLen:], metaAAD(docID))
	if err != nil {
		return domain.DocumentMeta{}, corrupt("metadata does not authenticate")
	}
	var meta domain.DocumentMeta
	if err := json.Unmarshal(plaintext, &meta); err != nil {
		return domain.DocumentMeta{}, fmt.Errorf("crypto: %w: metadata is not valid JSON: %w", domain.ErrCorrupt, err)
	}
	return meta, nil
}

// docAEAD derives the document key K from dek and docID and returns AES-256-GCM under it.
func docAEAD(dek []byte, docID string) (cipher.AEAD, error) {
	if len(dek) != dataKeyLen {
		return nil, fmt.Errorf("crypto: %w: data key must be %d bytes", domain.ErrInvalidInput, dataKeyLen)
	}
	key, err := hkdf.Key(sha256.New, dek, nil, docInfoPrefix+docID, dataKeyLen)
	if err != nil {
		return nil, fmt.Errorf("crypto: derive document key: %w", err)
	}
	defer clear(key) // the cipher keeps its own expanded copy
	aead, err := newGCM(key)
	if err != nil {
		return nil, fmt.Errorf("crypto: document key: %w", err)
	}
	return aead, nil
}

// streamAAD is the additional data of every frame of a document's stream.
func streamAAD(docID string) []byte { return []byte(streamMagic + docID) }

// metaAAD is the additional data of a document's sealed metadata.
func metaAAD(docID string) []byte { return []byte(metaAADPrefix + docID) }

// corrupt returns an error wrapping domain.ErrCorrupt.
func corrupt(detail string) error {
	return fmt.Errorf("crypto: %w: %s", domain.ErrCorrupt, detail)
}

// sealWriter is the io.WriteCloser returned by Sealer.SealWriter. buf holds the plaintext
// of the frame being filled; out holds the frame being written.
type sealWriter struct {
	dst     io.Writer
	aead    cipher.AEAD
	aad     []byte
	nonce   [gcmNonceLen]byte
	counter uint32
	buf     []byte
	out     []byte
	err     error
	closed  bool
}

// Write buffers p. A full frame is sealed only once more data follows it, so that the last
// frame, written by Close, is never empty unless the whole stream is.
func (w *sealWriter) Write(p []byte) (int, error) {
	if w.closed {
		return 0, errSealerClosed
	}
	if w.err != nil {
		return 0, w.err
	}
	written := 0
	for len(p) > 0 {
		if len(w.buf) == frameSize {
			if err := w.flush(flagMore); err != nil {
				w.err = err
				return written, err
			}
		}
		k := copy(w.buf[len(w.buf):frameSize], p)
		w.buf = w.buf[:len(w.buf)+k]
		p = p[k:]
		written += k
	}
	return written, nil
}

// Close seals the buffered plaintext as the last frame. It does not close dst. Calling it
// again returns the first call's result.
func (w *sealWriter) Close() error {
	if w.closed {
		return w.err
	}
	w.closed = true
	if w.err != nil {
		return w.err
	}
	w.err = w.flush(flagLast)
	return w.err
}

// flush seals the buffered plaintext as one frame and writes it to dst.
func (w *sealWriter) flush(flag byte) error {
	if flag == flagMore && w.counter == math.MaxUint32 {
		return errors.New("crypto: seal: stream exceeds the maximum number of frames")
	}
	binary.BigEndian.PutUint32(w.nonce[noncePrefixLen:], w.counter)
	w.nonce[gcmNonceLen-1] = flag
	sealed := w.aead.Seal(w.out[frameHeaderLen:frameHeaderLen], w.nonce[:], w.buf, w.aad)
	w.out[0] = flag
	binary.BigEndian.PutUint32(w.out[1:frameHeaderLen], uint32(len(sealed)))
	if _, err := w.dst.Write(w.out[:frameHeaderLen+len(sealed)]); err != nil {
		return fmt.Errorf("crypto: write frame: %w", err)
	}
	w.buf = w.buf[:0]
	w.counter++
	return nil
}

// openReader is the io.Reader returned by Sealer.OpenReader. frame holds the current frame,
// decrypted in place; pending is its plaintext not yet returned.
type openReader struct {
	src     io.Reader
	aead    cipher.AEAD
	aad     []byte
	nonce   [gcmNonceLen]byte
	counter uint32
	frame   []byte
	pending []byte
	err     error
	started bool
	done    bool
}

// Read returns authenticated plaintext. Errors are sticky.
func (r *openReader) Read(p []byte) (int, error) {
	for len(r.pending) == 0 {
		if r.err != nil {
			return 0, r.err
		}
		if r.done {
			r.err = io.EOF
			continue
		}
		if err := r.next(); err != nil {
			r.err = err
		}
	}
	n := copy(p, r.pending)
	r.pending = r.pending[n:]
	return n, nil
}

// next reads, checks and decrypts the next frame (and the stream header before the first).
func (r *openReader) next() error {
	if !r.started {
		var header [streamHeaderLen]byte
		if err := r.readFull(header[:], "stream header"); err != nil {
			return err
		}
		if string(header[:len(streamMagic)]) != streamMagic {
			return corrupt("not an FBX1 stream")
		}
		copy(r.nonce[:noncePrefixLen], header[len(streamMagic):])
		r.started = true
	}
	var fh [frameHeaderLen]byte
	if err := r.readFull(fh[:], "frame header"); err != nil {
		return err
	}
	flag := fh[0]
	n := binary.BigEndian.Uint32(fh[1:])
	switch flag {
	case flagMore:
		if n != maxFrameCiphertext {
			return corrupt(fmt.Sprintf("frame %d has length %d", r.counter, n))
		}
		if r.counter == math.MaxUint32 {
			return corrupt("too many frames")
		}
	case flagLast:
		if n < gcmTagLen || n > maxFrameCiphertext {
			return corrupt(fmt.Sprintf("last frame has length %d", n))
		}
	default:
		return corrupt(fmt.Sprintf("frame %d has flag %#x", r.counter, flag))
	}
	ciphertext := r.frame[:n]
	if err := r.readFull(ciphertext, "frame"); err != nil {
		return err
	}
	binary.BigEndian.PutUint32(r.nonce[noncePrefixLen:], r.counter)
	r.nonce[gcmNonceLen-1] = flag
	plaintext, err := r.aead.Open(ciphertext[:0], r.nonce[:], ciphertext, r.aad)
	if err != nil {
		return corrupt(fmt.Sprintf("frame %d does not authenticate", r.counter))
	}
	if flag == flagLast {
		var one [1]byte
		_, err := io.ReadFull(r.src, one[:])
		switch {
		case err == nil:
			return corrupt("data after the last frame")
		case !errors.Is(err, io.EOF):
			return fmt.Errorf("crypto: read sealed stream: %w", err)
		}
		r.done = true
	} else {
		r.counter++
	}
	r.pending = plaintext
	return nil
}

// readFull fills b from src. Running out of input means the stream was truncated.
func (r *openReader) readFull(b []byte, what string) error {
	if _, err := io.ReadFull(r.src, b); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return corrupt("truncated " + what)
		}
		return fmt.Errorf("crypto: read %s: %w", what, err)
	}
	return nil
}
