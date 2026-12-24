// Package conversion runs the built-in codecs in a short-lived copy of the
// Filebox binary. Worksheet names never appear in process arguments.
package conversion

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"

	"github.com/KauaMelchioretto/filebox-backend/internal/app"
	"github.com/KauaMelchioretto/filebox-backend/internal/domain"
)

type Engine struct {
	OfficeURL string
}

func (e Engine) Supports(source string) bool {
	return source != "docx" || e.OfficeURL != ""
}

func (e Engine) Convert(ctx context.Context, source string, data []byte, sheet *int, dst io.Writer) ([]string, error) {
	if source == "docx" {
		return nil, e.pdf(ctx, data, dst)
	}
	if source != "xlsx" {
		return nil, runCodec(ctx, source, data, dst)
	}
	if sheet == nil || *sheet < 0 {
		return nil, domain.ErrInvalidInput
	}
	var codes bytes.Buffer
	if err := invokeCodec(ctx, "xlsx:"+strconv.Itoa(*sheet), data, dst, &cappedWriter{&codes, 4096}); err != nil {
		return nil, err
	}
	var warnings []string
	// Only the first line is ours: the runtime may add its own messages when the child exits.
	if json.NewDecoder(&codes).Decode(&warnings) != nil || len(warnings) == 0 || warnings[0] != formattingLost {
		return nil, domain.ErrConverterUnavailable
	}
	for _, w := range warnings {
		switch w {
		case formattingLost, cachedValues, escapedText, hiddenIncluded:
		default:
			return nil, domain.ErrConverterUnavailable
		}
	}
	return warnings, nil
}

func (Engine) Sheets(ctx context.Context, data []byte) ([]app.Worksheet, error) {
	var out bytes.Buffer
	if err := runCodec(ctx, "xlsx:list", data, &cappedWriter{&out, 256 << 10}); err != nil {
		return nil, err
	}
	var sheets []app.Worksheet
	if json.Unmarshal(out.Bytes(), &sheets) != nil {
		return nil, domain.ErrConverterUnavailable
	}
	return sheets, nil
}

type cappedWriter struct {
	w    io.Writer
	left int
}

func (w *cappedWriter) Write(p []byte) (int, error) {
	if len(p) > w.left {
		return 0, domain.ErrPayloadTooLarge
	}
	w.left -= len(p)
	return w.w.Write(p)
}

func runCodec(ctx context.Context, source string, data []byte, dst io.Writer) error {
	return invokeCodec(ctx, source, data, dst, nil)
}

func invokeCodec(ctx context.Context, source string, data []byte, dst, diagnostics io.Writer) error {
	exe, err := os.Executable()
	if err != nil {
		return domain.ErrConverterUnavailable
	}
	cmd := exec.CommandContext(ctx, exe, "convert", source)
	cmd.Env = []string{"GOMAXPROCS=1", "GOMEMLIMIT=64MiB"}
	cmd.Stdin = bytes.NewReader(data)
	cmd.Stdout = dst
	cmd.Stderr = diagnostics
	err = cmd.Run()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		if code, ok := sheetErrors[exit.ExitCode()]; ok {
			return &app.ConversionFailedError{Code: code, Err: domain.ErrInvalidInput}
		}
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

var sheetErrors = map[int]string{
	12: "password_protected", 13: "formula_without_cache", 14: "no_visible_sheet",
	15: "sheet_not_found", 16: "sheet_hidden", 17: "empty_sheet", 18: "sheet_required",
}

func sheetError(code string) error {
	return &app.ConversionFailedError{Code: code, Err: domain.ErrInvalidInput}
}

// RunCodec is the entry point of the child process. No input or diagnostics
// from parsers are sent to the server log.
func RunCodec(source string, src io.Reader, dst io.Writer) int {
	maxBytes := 6 << 20
	option, xlsx := strings.CutPrefix(source, "xlsx:")
	if xlsx {
		maxBytes = maxXLSXInput
	}
	data, err := io.ReadAll(io.LimitReader(src, int64(maxBytes)+1))
	if err != nil {
		return invalidFile
	}
	if len(data) > maxBytes {
		return tooLarge
	}
	if xlsx {
		err = workbookCodec(data, option, dst, os.Stderr)
		var failed *app.ConversionFailedError
		if errors.As(err, &failed) {
			for exit, code := range sheetErrors {
				if failed.Code == code {
					return exit
				}
			}
		}
	} else {
		err = convertNative(source, data, dst)
	}
	if errors.Is(err, domain.ErrPayloadTooLarge) {
		return tooLarge
	}
	if err != nil {
		return invalidFile
	}
	return 0
}
