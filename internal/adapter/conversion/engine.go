// Package conversion runs the built-in codecs in a short-lived copy of the
// Filebox binary. Only the format and document bytes cross the process boundary.
package conversion

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"

	"github.com/KauaMelchioretto/filebox-backend/internal/domain"
)

type Engine struct {
	OfficeURL string
}

func (e Engine) Supports(source string) bool {
	return source != "docx" || e.OfficeURL != ""
}

func (e Engine) Convert(ctx context.Context, source string, data []byte, dst io.Writer) error {
	if source == "docx" {
		return e.pdf(ctx, data, dst)
	}
	return runCodec(ctx, source, data, dst)
}

func runCodec(ctx context.Context, source string, data []byte, dst io.Writer) error {
	exe, err := os.Executable()
	if err != nil {
		return domain.ErrConverterUnavailable
	}
	cmd := exec.CommandContext(ctx, exe, "convert", source)
	cmd.Env = []string{"GOMAXPROCS=1", "GOMEMLIMIT=64MiB"}
	cmd.Stdin = bytes.NewReader(data)
	cmd.Stdout = dst
	err = cmd.Run()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		switch exit.ExitCode() {
		case invalidFile:
			return domain.ErrInvalidInput
		case tooLarge:
			return domain.ErrPayloadTooLarge
		}
	}
	return err
}

const (
	invalidFile = 10
	tooLarge    = 11
)

// RunCodec is the entry point of the child process. No input or diagnostics
// from parsers are sent to the server log.
func RunCodec(source string, src io.Reader, dst io.Writer) int {
	const maxBytes = 6 << 20
	data, err := io.ReadAll(io.LimitReader(src, maxBytes+1))
	if err != nil {
		return invalidFile
	}
	if len(data) > maxBytes {
		return tooLarge
	}
	err = convertNative(source, data, dst)
	if errors.Is(err, domain.ErrPayloadTooLarge) {
		return tooLarge
	}
	if err != nil {
		return invalidFile
	}
	return 0
}
