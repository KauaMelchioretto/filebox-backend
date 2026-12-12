package crypto

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/KauaMelchioretto/filebox-backend/internal/domain"
)

const testDocID = "0b6c8f9e-4a2d-4c1b-9e3f-2a7d5c8b1e40"

var errBoom = errors.New("boom")

func testDEK(b byte) []byte { return bytes.Repeat([]byte{b}, dataKeyLen) }

func randomData(tb testing.TB, n int) []byte {
	tb.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		tb.Fatalf("rand: %v", err)
	}
	return b
}

// sealBytes seals data, writing it in chunks of chunk bytes (all at once when chunk <= 0).
func sealBytes(tb testing.TB, dek []byte, docID string, data []byte, chunk int) []byte {
	tb.Helper()
	var buf bytes.Buffer
	w, err := NewSealer().SealWriter(&buf, dek, docID)
	if err != nil {
		tb.Fatalf("SealWriter: %v", err)
	}
	if chunk <= 0 {
		chunk = len(data) + 1
	}
	for rest := data; len(rest) > 0; {
		n := min(chunk, len(rest))
		if _, err := w.Write(rest[:n]); err != nil {
			tb.Fatalf("Write: %v", err)
		}
		rest = rest[n:]
	}
	if err := w.Close(); err != nil {
		tb.Fatalf("Close: %v", err)
	}
	return buf.Bytes()
}

func openBytes(dek []byte, docID string, blob []byte) ([]byte, error) {
	r, err := NewSealer().OpenReader(bytes.NewReader(blob), dek, docID)
	if err != nil {
		return nil, err
	}
	return io.ReadAll(r)
}

// sealedLen is the size of a sealed stream of n plaintext bytes.
func sealedLen(n int) int {
	frames := max(1, (n+frameSize-1)/frameSize)
	return streamHeaderLen + frames*(frameHeaderLen+gcmTagLen) + n
}

func concat(parts ...[]byte) []byte { return bytes.Join(parts, nil) }

type closeTracker struct {
	bytes.Buffer
	closed bool
}

func (c *closeTracker) Close() error {
	c.closed = true
	return nil
}

// failingWriter accepts limit bytes, then fails every write.
type failingWriter struct {
	limit int
	n     int
}

func (w *failingWriter) Write(p []byte) (int, error) {
	if w.n+len(p) > w.limit {
		return 0, errBoom
	}
	w.n += len(p)
	return len(p), nil
}

func TestSealerRoundTrip(t *testing.T) {
	t.Parallel()
	sizes := []int{0, 1, frameSize - 1, frameSize, frameSize + 1, 3*frameSize + 7, 1 << 20}
	for _, size := range sizes {
		for _, chunk := range []int{0, 7919} {
			t.Run(fmt.Sprintf("size=%d,chunk=%d", size, chunk), func(t *testing.T) {
				t.Parallel()
				data := randomData(t, size)
				blob := sealBytes(t, testDEK(1), testDocID, data, chunk)
				if len(blob) != sealedLen(size) {
					t.Fatalf("sealed length = %d, want %d", len(blob), sealedLen(size))
				}
				if !bytes.HasPrefix(blob, []byte("FBX1")) {
					t.Fatalf("sealed stream starts with %q, want FBX1", blob[:4])
				}
				got, err := openBytes(testDEK(1), testDocID, blob)
				if err != nil {
					t.Fatalf("open: %v", err)
				}
				if !bytes.Equal(got, data) {
					t.Fatalf("round trip mismatch: got %d bytes, want %d", len(got), len(data))
				}
			})
		}
	}
}

func TestSealerFrameLayout(t *testing.T) {
	t.Parallel()
	blob := sealBytes(t, testDEK(1), testDocID, randomData(t, frameSize+5), 0)
	first := blob[streamHeaderLen:]
	if first[0] != 0x00 || binary.BigEndian.Uint32(first[1:5]) != frameSize+16 {
		t.Fatalf("first frame header = %x, want flag 00 and length %d", first[:5], frameSize+16)
	}
	last := first[5+frameSize+16:]
	if last[0] != 0x01 || binary.BigEndian.Uint32(last[1:5]) != 5+16 || len(last) != 5+5+16 {
		t.Fatalf("last frame header = %x (len %d), want flag 01 and length 21", last[:5], len(last))
	}
}

func TestSealerOpenSmallReads(t *testing.T) {
	t.Parallel()
	data := randomData(t, 2*frameSize+3)
	blob := sealBytes(t, testDEK(1), testDocID, data, 0)
	s := NewSealer()

	r, err := s.OpenReader(iotest.OneByteReader(bytes.NewReader(blob)), testDEK(1), testDocID)
	if err != nil {
		t.Fatalf("OpenReader: %v", err)
	}
	got, err := io.ReadAll(iotest.OneByteReader(r))
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("one-byte reads: %d bytes, err %v; want %d bytes", len(got), err, len(data))
	}

	r, err = s.OpenReader(bytes.NewReader(blob), testDEK(1), testDocID)
	if err != nil {
		t.Fatalf("OpenReader: %v", err)
	}
	if err := iotest.TestReader(r, data); err != nil {
		t.Fatalf("io.Reader contract: %v", err)
	}
}

func TestSealerIsRandomized(t *testing.T) {
	t.Parallel()
	data := []byte("same plaintext")
	a := sealBytes(t, testDEK(1), testDocID, data, 0)
	b := sealBytes(t, testDEK(1), testDocID, data, 0)
	if bytes.Equal(a, b) {
		t.Fatal("two seals of the same plaintext are equal; the nonce prefix is not random")
	}
}

func TestSealerOpenRejectsTampering(t *testing.T) {
	t.Parallel()
	data := randomData(t, 3*frameSize+7)
	blob := sealBytes(t, testDEK(1), testDocID, data, 0)
	const fullFrame = frameHeaderLen + frameSize + gcmTagLen
	frameAt := func(i int) int { return streamHeaderLen + i*fullFrame }
	frame := func(i int) []byte {
		start := frameAt(i)
		return blob[start : start+fullFrame]
	}
	lastAt := frameAt(3)
	flip := func(i int) []byte {
		b := bytes.Clone(blob)
		b[i] ^= 0x80
		return b
	}
	set := func(i int, v byte) []byte {
		b := bytes.Clone(blob)
		b[i] = v
		return b
	}
	withLen := func(at int, n uint32) []byte {
		b := bytes.Clone(blob)
		binary.BigEndian.PutUint32(b[at+1:], n)
		return b
	}
	dek := testDEK(1)
	tests := []struct {
		name  string
		dek   []byte
		docID string
		blob  []byte
	}{
		{"flipped magic", dek, testDocID, flip(0)},
		{"flipped nonce prefix", dek, testDocID, flip(len(streamMagic) + 2)},
		{"first frame marked last", dek, testDocID, set(frameAt(0), flagLast)},
		{"invalid flag", dek, testDocID, set(frameAt(0), 0x02)},
		{"flipped length of first frame", dek, testDocID, flip(frameAt(0) + 4)},
		{"last frame length below tag size", dek, testDocID, withLen(lastAt, gcmTagLen-1)},
		{"last frame length above frame size", dek, testDocID, withLen(lastAt, maxFrameCiphertext+1)},
		{"last frame length past end", dek, testDocID, withLen(lastAt, 7+gcmTagLen+1)},
		{"flipped ciphertext in first frame", dek, testDocID, flip(frameAt(0) + frameHeaderLen + 100)},
		{"flipped tag of second frame", dek, testDocID, flip(frameAt(2) - 1)},
		{"flipped byte in last frame", dek, testDocID, flip(len(blob) - 3)},
		{"swapped frames", dek, testDocID, concat(blob[:frameAt(0)], frame(1), frame(0), blob[frameAt(2):])},
		{"duplicated frame", dek, testDocID, concat(blob[:frameAt(1)], frame(0), blob[frameAt(1):])},
		{"dropped middle frame", dek, testDocID, concat(blob[:frameAt(1)], blob[frameAt(2):])},
		{"last frame moved first", dek, testDocID, concat(blob[:frameAt(0)], blob[lastAt:], blob[frameAt(0):lastAt])},
		{"empty", dek, testDocID, nil},
		{"truncated header", dek, testDocID, blob[:streamHeaderLen-1]},
		{"header only", dek, testDocID, blob[:streamHeaderLen]},
		{"truncated frame header", dek, testDocID, blob[:frameAt(1)+2]},
		{"truncated inside frame", dek, testDocID, blob[:frameAt(1)+100]},
		{"truncated before last frame", dek, testDocID, blob[:lastAt]},
		{"truncated inside last frame", dek, testDocID, blob[:len(blob)-1]},
		{"trailing byte", dek, testDocID, concat(blob, []byte{0})},
		{"trailing copy of last frame", dek, testDocID, concat(blob, blob[lastAt:])},
		{"wrong doc id", dek, "1b6c8f9e-4a2d-4c1b-9e3f-2a7d5c8b1e40", blob},
		{"wrong dek", testDEK(2), testDocID, blob},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := openBytes(tc.dek, tc.docID, tc.blob)
			if !errors.Is(err, domain.ErrCorrupt) {
				t.Fatalf("open error = %v, want ErrCorrupt", err)
			}
			if bytes.Equal(got, data) {
				t.Fatal("a tampered stream released the whole plaintext")
			}
		})
	}
}

func TestSealerOpenPropagatesReadErrors(t *testing.T) {
	t.Parallel()
	blob := sealBytes(t, testDEK(1), testDocID, randomData(t, frameSize+10), 0)
	after := func(n int) io.Reader {
		return io.MultiReader(bytes.NewReader(blob[:n]), iotest.ErrReader(errBoom))
	}
	tests := []struct {
		name string
		src  io.Reader
	}{
		{"in header", after(0)},
		{"in frame header", after(streamHeaderLen + 1)},
		{"in frame", after(streamHeaderLen + frameHeaderLen + 10)},
		{"after last frame", after(len(blob))},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r, err := NewSealer().OpenReader(tc.src, testDEK(1), testDocID)
			if err != nil {
				t.Fatalf("OpenReader: %v", err)
			}
			_, err = io.ReadAll(r)
			if !errors.Is(err, errBoom) || errors.Is(err, domain.ErrCorrupt) {
				t.Fatalf("read error = %v, want the source's error and not ErrCorrupt", err)
			}
			if _, again := r.Read(make([]byte, 1)); !errors.Is(again, errBoom) {
				t.Fatalf("error is not sticky: %v", again)
			}
		})
	}
}

func TestSealWriterDstErrors(t *testing.T) {
	t.Parallel()
	s := NewSealer()
	if _, err := s.SealWriter(&failingWriter{limit: 0}, testDEK(1), testDocID); !errors.Is(err, errBoom) {
		t.Fatalf("SealWriter with failing dst: %v, want errBoom", err)
	}

	w, err := s.SealWriter(&failingWriter{limit: streamHeaderLen}, testDEK(1), testDocID)
	if err != nil {
		t.Fatalf("SealWriter: %v", err)
	}
	n, err := w.Write(make([]byte, 2*frameSize+1))
	if !errors.Is(err, errBoom) || n != frameSize {
		t.Fatalf("Write = %d, %v; want %d, errBoom", n, err, frameSize)
	}
	if _, err := w.Write([]byte{1}); !errors.Is(err, errBoom) {
		t.Fatalf("Write after failure: %v, want errBoom", err)
	}
	if err := w.Close(); !errors.Is(err, errBoom) {
		t.Fatalf("Close after failure: %v, want errBoom", err)
	}

	w, err = s.SealWriter(&failingWriter{limit: streamHeaderLen}, testDEK(1), testDocID)
	if err != nil {
		t.Fatalf("SealWriter: %v", err)
	}
	if _, err := w.Write([]byte("buffered")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if err := w.Close(); !errors.Is(err, errBoom) {
		t.Fatalf("Close with failing dst: %v, want errBoom", err)
	}
	if err := w.Close(); !errors.Is(err, errBoom) {
		t.Fatalf("second Close: %v, want errBoom", err)
	}
}

func TestSealWriterClose(t *testing.T) {
	t.Parallel()
	dst := &closeTracker{}
	w, err := NewSealer().SealWriter(dst, testDEK(1), testDocID)
	if err != nil {
		t.Fatalf("SealWriter: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if dst.closed {
		t.Fatal("Close closed dst")
	}
	if dst.Len() != sealedLen(0) {
		t.Fatalf("empty stream is %d bytes, want %d", dst.Len(), sealedLen(0))
	}
	if _, err := w.Write([]byte("late")); !errors.Is(err, errSealerClosed) {
		t.Fatalf("Write after Close: %v, want errSealerClosed", err)
	}
	if dst.Len() != sealedLen(0) {
		t.Fatal("Write after Close wrote to dst")
	}
}

func TestSealerFrameCounterLimit(t *testing.T) {
	t.Parallel()
	wc, err := NewSealer().SealWriter(io.Discard, testDEK(1), testDocID)
	if err != nil {
		t.Fatalf("SealWriter: %v", err)
	}
	w := wc.(*sealWriter)
	w.counter = math.MaxUint32
	if _, err := w.Write(make([]byte, frameSize+1)); err == nil {
		t.Fatal("writer reused frame counter 0 after wrapping")
	}

	blob := sealBytes(t, testDEK(1), testDocID, randomData(t, frameSize+1), 0)
	rc, err := NewSealer().OpenReader(bytes.NewReader(blob), testDEK(1), testDocID)
	if err != nil {
		t.Fatalf("OpenReader: %v", err)
	}
	r := rc.(*openReader)
	r.counter = math.MaxUint32
	if _, err := io.ReadAll(r); !errors.Is(err, domain.ErrCorrupt) {
		t.Fatalf("reader past the frame counter limit: %v, want ErrCorrupt", err)
	}
}

func TestSealerRejectsBadDataKey(t *testing.T) {
	t.Parallel()
	s := NewSealer()
	for _, dek := range [][]byte{nil, make([]byte, 16), make([]byte, 33)} {
		if _, err := s.SealWriter(io.Discard, dek, testDocID); !errors.Is(err, domain.ErrInvalidInput) {
			t.Errorf("SealWriter(%d-byte key): %v, want ErrInvalidInput", len(dek), err)
		}
		if _, err := s.OpenReader(bytes.NewReader(nil), dek, testDocID); !errors.Is(err, domain.ErrInvalidInput) {
			t.Errorf("OpenReader(%d-byte key): %v, want ErrInvalidInput", len(dek), err)
		}
		if _, err := s.SealMeta(dek, testDocID, domain.DocumentMeta{}); !errors.Is(err, domain.ErrInvalidInput) {
			t.Errorf("SealMeta(%d-byte key): %v, want ErrInvalidInput", len(dek), err)
		}
		if _, err := s.OpenMeta(dek, testDocID, make([]byte, 64)); !errors.Is(err, domain.ErrInvalidInput) {
			t.Errorf("OpenMeta(%d-byte key): %v, want ErrInvalidInput", len(dek), err)
		}
	}
}

func TestSealerMetaRoundTrip(t *testing.T) {
	t.Parallel()
	s := NewSealer()
	meta := domain.DocumentMeta{Name: "relatório 2026 ✓.pdf", MimeType: "application/pdf", SHA256: strings.Repeat("ab", 32)}
	sealed, err := s.SealMeta(testDEK(1), testDocID, meta)
	if err != nil {
		t.Fatalf("SealMeta: %v", err)
	}
	if bytes.Contains(sealed, []byte("application/pdf")) {
		t.Fatal("sealed metadata contains plaintext")
	}
	got, err := s.OpenMeta(testDEK(1), testDocID, sealed)
	if err != nil {
		t.Fatalf("OpenMeta: %v", err)
	}
	if got != meta {
		t.Fatalf("OpenMeta = %+v, want %+v", got, meta)
	}
	again, err := s.SealMeta(testDEK(1), testDocID, meta)
	if err != nil {
		t.Fatalf("SealMeta: %v", err)
	}
	if bytes.Equal(again, sealed) {
		t.Fatal("two seals of the same metadata are equal; the nonce is not random")
	}
}

func TestSealerOpenMetaRejectsTampering(t *testing.T) {
	t.Parallel()
	s := NewSealer()
	meta := domain.DocumentMeta{Name: "a.txt", MimeType: "text/plain", SHA256: strings.Repeat("0", 64)}
	sealed, err := s.SealMeta(testDEK(1), testDocID, meta)
	if err != nil {
		t.Fatalf("SealMeta: %v", err)
	}
	flip := func(i int) []byte {
		b := bytes.Clone(sealed)
		b[i] ^= 0x01
		return b
	}
	aead, err := docAEAD(testDEK(1), testDocID)
	if err != nil {
		t.Fatalf("docAEAD: %v", err)
	}
	nonce := make([]byte, gcmNonceLen)
	notJSON := aead.Seal(bytes.Clone(nonce), nonce, []byte("{not json"), []byte(metaAADPrefix+testDocID))
	streamAADSealed := aead.Seal(bytes.Clone(nonce), nonce, []byte("{}"), streamAAD(testDocID))
	dek := testDEK(1)
	tests := []struct {
		name   string
		dek    []byte
		docID  string
		sealed []byte
	}{
		{"flipped nonce", dek, testDocID, flip(0)},
		{"flipped ciphertext", dek, testDocID, flip(gcmNonceLen)},
		{"flipped tag", dek, testDocID, flip(len(sealed) - 1)},
		{"truncated", dek, testDocID, sealed[:len(sealed)-1]},
		{"too short", dek, testDocID, sealed[:gcmNonceLen+gcmTagLen-1]},
		{"empty", dek, testDocID, nil},
		{"wrong doc id", dek, "other-doc", sealed},
		{"wrong dek", testDEK(2), testDocID, sealed},
		{"sealed with stream AAD", dek, testDocID, streamAADSealed},
		{"authentic but not JSON", dek, testDocID, notJSON},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := s.OpenMeta(tc.dek, tc.docID, tc.sealed)
			if !errors.Is(err, domain.ErrCorrupt) || got != (domain.DocumentMeta{}) {
				t.Fatalf("OpenMeta = %+v, %v; want zero, ErrCorrupt", got, err)
			}
		})
	}
}

func BenchmarkSeal(b *testing.B) {
	data := randomData(b, 1<<20)
	s := NewSealer()
	dek := testDEK(1)
	b.SetBytes(int64(len(data)))
	b.ReportAllocs()
	for b.Loop() {
		w, err := s.SealWriter(io.Discard, dek, testDocID)
		if err != nil {
			b.Fatal(err)
		}
		if _, err := w.Write(data); err != nil {
			b.Fatal(err)
		}
		if err := w.Close(); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkOpen(b *testing.B) {
	data := randomData(b, 1<<20)
	dek := testDEK(1)
	blob := sealBytes(b, dek, testDocID, data, 0)
	s := NewSealer()
	b.SetBytes(int64(len(data)))
	b.ReportAllocs()
	for b.Loop() {
		r, err := s.OpenReader(bytes.NewReader(blob), dek, testDocID)
		if err != nil {
			b.Fatal(err)
		}
		if _, err := io.Copy(io.Discard, r); err != nil {
			b.Fatal(err)
		}
	}
}
