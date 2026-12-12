package app

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"math/rand/v2"
	"runtime"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"

	"github.com/KauaMelchioretto/filebox-backend/internal/domain"
)

var (
	aliceSession = domain.Session{UserID: "user-alice", Nickname: "alice", DEK: bytes.Repeat([]byte{1}, 32)}
	bobSession   = domain.Session{UserID: "user-bob", Nickname: "bob", DEK: bytes.Repeat([]byte{2}, 32)}
)

// docEnv is a DocumentService wired to fakes.
type docEnv struct {
	clock   *fakeClock
	docs    *fakeDocs
	blobs   *fakeBlobs
	sealer  *fakeSealer
	comp    *fakeCompressor
	tickets *fakeTickets
	svc     *DocumentService
}

func newDocEnv(limits Limits) *docEnv {
	e := &docEnv{
		clock:   newFakeClock(),
		docs:    newFakeDocs(),
		blobs:   newFakeBlobs(),
		sealer:  &fakeSealer{},
		comp:    &fakeCompressor{},
		tickets: newFakeTickets(),
	}
	e.svc = &DocumentService{
		Docs:       e.docs,
		Blobs:      e.blobs,
		Sealer:     e.sealer,
		Compressor: e.comp,
		Tickets:    e.tickets,
		Clock:      e.clock,
		Limits:     limits,
	}
	return e
}

// textData is compressible, deterministic data.
func textData(n int) []byte {
	const line = "Filebox stores documents compressed and encrypted on a small ARM box.\n"
	return bytes.Repeat([]byte(line), n/len(line)+1)[:n]
}

// randomData is incompressible, deterministic data.
func randomData(n int, seed uint64) []byte {
	r := rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15))
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(r.Uint32())
	}
	return b
}

func hexSHA(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func zstdOf(t testing.TB, b []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w, err := zstd.NewWriter(&buf, zstd.WithEncoderConcurrency(1))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(b); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func gzipOf(t testing.TB, b []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	if _, err := w.Write(b); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func unzstd(t testing.TB, b []byte) []byte {
	t.Helper()
	d, err := zstd.NewReader(bytes.NewReader(b), zstd.WithDecoderConcurrency(1))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	out, err := io.ReadAll(d)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// errReader returns data, then err.
type errReader struct {
	data []byte
	err  error
}

func (r *errReader) Read(p []byte) (int, error) {
	if len(r.data) == 0 {
		return 0, r.err
	}
	n := copy(p, r.data)
	r.data = r.data[n:]
	return n, nil
}

func wantErr(t testing.TB, got, want error) {
	t.Helper()
	if want == nil {
		if got != nil {
			t.Fatalf("unexpected error: %v", got)
		}
		return
	}
	if !errors.Is(got, want) {
		t.Fatalf("error = %v, want %v", got, want)
	}
}

// readAll reads and closes c's body.
func readAll(t testing.TB, c Content) []byte {
	t.Helper()
	defer c.Body.Close()
	b, err := io.ReadAll(c.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return b
}

// checkNoGoroutineLeak waits until the goroutine count drops back to base.
func checkNoGoroutineLeak(t *testing.T, base int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		n := runtime.NumGoroutine()
		if n <= base {
			return
		}
		if time.Now().After(deadline) {
			buf := make([]byte, 1<<20)
			buf = buf[:runtime.Stack(buf, true)]
			t.Fatalf("goroutine leak: %d running, %d at start\n%s", n, base, buf)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// waitFor polls cond until it holds.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(time.Millisecond)
	}
}
