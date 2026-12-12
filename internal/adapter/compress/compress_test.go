package compress

import (
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"testing"

	"github.com/klauspost/compress/zstd"
)

// sampleData returns n bytes of compressible, text-like data.
func sampleData(n int) []byte {
	var b bytes.Buffer
	for i := 0; b.Len() < n; i++ {
		fmt.Fprintf(&b, "line %d: the quick brown fox jumps over the lazy dog %x\n", i, i*7919)
	}
	return b.Bytes()[:n]
}

func compressZstd(t *testing.T, c *Compressor, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w, err := c.NewZstdWriter(&buf)
	if err != nil {
		t.Fatalf("NewZstdWriter: %v", err)
	}
	if _, err := w.Write(data); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	return buf.Bytes()
}

// decompressZstd hides the bytes.Reader type so the decoder takes its streaming path.
func decompressZstd(c *Compressor, stream []byte) ([]byte, error) {
	r, err := c.NewZstdReader(io.MultiReader(bytes.NewReader(stream)))
	if err != nil {
		return nil, err
	}
	defer r.Close()
	return io.ReadAll(r)
}

type closeTracker struct {
	bytes.Buffer
	closed bool
}

func (c *closeTracker) Close() error {
	c.closed = true
	return nil
}

func TestParseLevel(t *testing.T) {
	t.Parallel()
	tests := []struct {
		in   string
		want zstd.EncoderLevel
	}{
		{"", zstd.SpeedDefault},
		{"default", zstd.SpeedDefault},
		{"fastest", zstd.SpeedFastest},
		{"better", zstd.SpeedBetterCompression},
		{"best", zstd.SpeedBestCompression},
		{" Best ", zstd.SpeedBestCompression},
	}
	for _, tc := range tests {
		got, err := ParseLevel(tc.in)
		if err != nil || got != tc.want {
			t.Errorf("ParseLevel(%q) = %v, %v; want %v, nil", tc.in, got, err, tc.want)
		}
	}
	for _, in := range []string{"ultra", "3", "fast"} {
		if _, err := ParseLevel(in); err == nil {
			t.Errorf("ParseLevel(%q) succeeded, want an error", in)
		}
	}
}

func TestNewDefaults(t *testing.T) {
	t.Parallel()
	c := New(Options{})
	if c.level != zstd.SpeedDefault || c.concurrency != DefaultConcurrency || c.maxWindow != DefaultMaxWindowBytes || c.levelErr != nil {
		t.Fatalf("New(Options{}) = %+v, want defaults", c)
	}
	c = New(Options{Level: "best", Concurrency: 3, MaxWindowBytes: 1 << 20})
	if c.level != zstd.SpeedBestCompression || c.concurrency != 3 || c.maxWindow != 1<<20 {
		t.Fatalf("New kept %+v, want the given options", c)
	}
}

func TestZstdRoundTrip(t *testing.T) {
	t.Parallel()
	for _, level := range []string{"fastest", "default", "better", "best"} {
		for _, size := range []int{0, 1, 100 << 10, 1<<20 + 3} {
			t.Run(fmt.Sprintf("%s,%d", level, size), func(t *testing.T) {
				t.Parallel()
				c := New(Options{Level: level})
				data := sampleData(size)
				stream := compressZstd(t, c, data)
				if size >= 100<<10 && len(stream) >= size/2 {
					t.Errorf("compressed %d bytes into %d; expected real compression", size, len(stream))
				}
				got, err := decompressZstd(c, stream)
				if err != nil {
					t.Fatalf("decompress: %v", err)
				}
				if !bytes.Equal(got, data) {
					t.Fatalf("round trip mismatch: got %d bytes, want %d", len(got), len(data))
				}
			})
		}
	}
}

func TestZstdWriterDoesNotCloseDst(t *testing.T) {
	t.Parallel()
	c := New(Options{})
	dst := &closeTracker{}
	w, err := c.NewZstdWriter(dst)
	if err != nil {
		t.Fatalf("NewZstdWriter: %v", err)
	}
	data := sampleData(1000)
	if _, err := w.Write(data); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if dst.closed {
		t.Fatal("Close closed dst")
	}
	got, err := decompressZstd(c, dst.Bytes())
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("decompress after Close: %d bytes, %v", len(got), err)
	}
}

func TestZstdReaderWindowLimit(t *testing.T) {
	t.Parallel()
	const limit = 1 << 20
	c := New(Options{MaxWindowBytes: limit})
	// More than one 128 KiB block, so the encoder streams and declares its window.
	data := sampleData(2 << 20)
	encode := func(t *testing.T, window int) []byte {
		t.Helper()
		var buf bytes.Buffer
		enc, err := zstd.NewWriter(&buf, zstd.WithWindowSize(window), zstd.WithEncoderConcurrency(1))
		if err != nil {
			t.Fatalf("zstd.NewWriter: %v", err)
		}
		if _, err := enc.Write(data); err != nil {
			t.Fatalf("Write: %v", err)
		}
		if err := enc.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		return buf.Bytes()
	}
	t.Run("larger window is rejected", func(t *testing.T) {
		t.Parallel()
		_, err := decompressZstd(c, encode(t, 4*limit))
		if !errors.Is(err, zstd.ErrWindowSizeExceeded) {
			t.Fatalf("decompress error = %v, want zstd.ErrWindowSizeExceeded", err)
		}
	})
	t.Run("smaller window is accepted", func(t *testing.T) {
		t.Parallel()
		got, err := decompressZstd(c, encode(t, limit/2))
		if err != nil || !bytes.Equal(got, data) {
			t.Fatalf("decompress: %d bytes, %v; want %d bytes", len(got), err, len(data))
		}
	})
}

func TestZstdReaderRejectsGarbage(t *testing.T) {
	t.Parallel()
	c := New(Options{})
	for _, in := range [][]byte{[]byte("definitely not zstd"), sampleData(300 << 10)} {
		r, err := c.NewZstdReader(bytes.NewReader(in))
		if err == nil {
			_, err = io.ReadAll(r)
			r.Close()
		}
		if err == nil {
			t.Errorf("decoding %d bytes of garbage succeeded", len(in))
		}
	}
}

func TestInvalidConfiguration(t *testing.T) {
	t.Parallel()
	if _, err := New(Options{Level: "ultra"}).NewZstdWriter(io.Discard); err == nil {
		t.Error("NewZstdWriter with an unknown level succeeded")
	}
	if _, err := New(Options{MaxWindowBytes: 1}).NewZstdReader(bytes.NewReader(nil)); err == nil {
		t.Error("NewZstdReader with a 1-byte window limit succeeded")
	}
	var zero Compressor
	if _, err := zero.NewZstdWriter(io.Discard); err == nil {
		t.Error("zero-value NewZstdWriter succeeded")
	}
}

func TestGzipReaderRoundTrip(t *testing.T) {
	t.Parallel()
	data := sampleData(300 << 10)
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(data); err != nil {
		t.Fatalf("gzip Write: %v", err)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("gzip Close: %v", err)
	}
	r, err := New(Options{}).NewGzipReader(&buf)
	if err != nil {
		t.Fatalf("NewGzipReader: %v", err)
	}
	got, err := io.ReadAll(r)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if err := r.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if !bytes.Equal(got, data) {
		t.Fatalf("round trip mismatch: got %d bytes, want %d", len(got), len(data))
	}
}

func TestGzipReaderRejectsInvalid(t *testing.T) {
	t.Parallel()
	for _, in := range [][]byte{nil, []byte("not gzip at all")} {
		if _, err := New(Options{}).NewGzipReader(bytes.NewReader(in)); err == nil {
			t.Errorf("NewGzipReader(%q) succeeded", in)
		}
	}
}

func BenchmarkZstd(b *testing.B) {
	c := New(Options{})
	data := sampleData(4 << 20)
	b.SetBytes(int64(len(data)))
	b.ReportAllocs()
	for b.Loop() {
		w, err := c.NewZstdWriter(io.Discard)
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
