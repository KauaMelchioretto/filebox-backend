// Package compress implements app.Compressor: zstd streams (github.com/klauspost/compress/zstd)
// for stored documents, and gzip decoding for uploads sent with Content-Encoding: gzip.
package compress

import (
	"compress/gzip"
	"fmt"
	"io"
	"strings"

	"github.com/KauaMelchioretto/filebox-backend/internal/app"
	"github.com/klauspost/compress/zstd"
)

const (
	// DefaultLevel is the zstd level used when Options.Level is empty.
	DefaultLevel = "default"
	// DefaultConcurrency is the number of goroutines per zstd encoder when
	// Options.Concurrency is below 1.
	DefaultConcurrency = 2
	// DefaultMaxWindowBytes is the largest zstd window the decoder accepts when
	// Options.MaxWindowBytes is 0 (64 MiB).
	DefaultMaxWindowBytes = 64 << 20
)

// Options configures a Compressor. Zero fields take their defaults.
type Options struct {
	// Level is the zstd encoder level: fastest, default, better or best (default "default").
	Level string
	// Concurrency is the number of goroutines each zstd encoder may use (default 2).
	Concurrency int
	// MaxWindowBytes is the largest window a zstd frame may declare and still be decoded
	// (default 64 MiB). It bounds the decoder's memory; the minimum zstd allows is 1 KiB.
	MaxWindowBytes uint64
}

// Compressor implements app.Compressor. It is safe for concurrent use; every reader and
// writer it returns is independent and not safe for concurrent use.
type Compressor struct {
	level       zstd.EncoderLevel
	concurrency int
	maxWindow   uint64
	levelErr    error
}

var _ app.Compressor = (*Compressor)(nil)

// New returns a Compressor configured by opts. An unknown Level makes NewZstdWriter fail;
// validate it beforehand with ParseLevel to fail at start-up instead.
func New(opts Options) *Compressor {
	c := &Compressor{concurrency: opts.Concurrency, maxWindow: opts.MaxWindowBytes}
	if c.concurrency < 1 {
		c.concurrency = DefaultConcurrency
	}
	if c.maxWindow == 0 {
		c.maxWindow = DefaultMaxWindowBytes
	}
	c.level, c.levelErr = ParseLevel(opts.Level)
	return c
}

// ParseLevel maps a level name to a zstd encoder level: fastest, default, better or best,
// case-insensitive; empty means default.
func ParseLevel(s string) (zstd.EncoderLevel, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", DefaultLevel:
		return zstd.SpeedDefault, nil
	case "fastest":
		return zstd.SpeedFastest, nil
	case "better":
		return zstd.SpeedBetterCompression, nil
	case "best":
		return zstd.SpeedBestCompression, nil
	}
	return zstd.SpeedDefault, fmt.Errorf("compress: unknown zstd level %q (want fastest, default, better or best)", s)
}

// NewZstdWriter returns an encoder writing a zstd stream into dst. Close flushes the final
// block and frame but does not close dst.
func (c *Compressor) NewZstdWriter(dst io.Writer) (io.WriteCloser, error) {
	if c.levelErr != nil {
		return nil, c.levelErr
	}
	enc, err := zstd.NewWriter(dst,
		zstd.WithEncoderLevel(c.level),
		zstd.WithEncoderConcurrency(c.concurrency),
		zstd.WithLowerEncoderMem(true),
	)
	if err != nil {
		return nil, fmt.Errorf("compress: new zstd writer: %w", err)
	}
	return enc, nil
}

// NewZstdReader returns a decoder of the zstd stream in src. It decodes on the reading
// goroutine with the low-memory options and fails frames whose window exceeds the
// configured limit with an error matching zstd.ErrWindowSizeExceeded. Close releases the
// decoder; it does not close src.
func (c *Compressor) NewZstdReader(src io.Reader) (io.ReadCloser, error) {
	dec, err := zstd.NewReader(src,
		zstd.WithDecoderConcurrency(1),
		zstd.WithDecoderLowmem(true),
		zstd.WithDecoderMaxWindow(c.maxWindow),
	)
	if err != nil {
		if dec != nil {
			dec.Close()
		}
		return nil, fmt.Errorf("compress: new zstd reader: %w", err)
	}
	return dec.IOReadCloser(), nil
}

// NewGzipReader returns a reader decompressing the gzip stream (members concatenated, as
// gzip allows) in src. Close does not close src.
func (c *Compressor) NewGzipReader(src io.Reader) (io.ReadCloser, error) {
	zr, err := gzip.NewReader(src)
	if err != nil {
		return nil, fmt.Errorf("compress: read gzip header: %w", err)
	}
	return zr, nil
}
