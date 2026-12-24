package domain

import (
	"errors"
	"time"
)

var (
	ErrUnsupportedConversion  = errors.New("unsupported conversion")
	ErrConverterNotConfigured = errors.New("converter not configured")
	ErrConversionQueueFull    = errors.New("conversion queue full")
	ErrConverterUnavailable   = errors.New("converter unavailable")
)

// Conversion contains no session credentials or plaintext document metadata.
// A successful job's ID also identifies its output document.
type Conversion struct {
	ID, OwnerID, SourceID, Target    string
	Status, ErrorCode                string
	CreatedAt, StartedAt, FinishedAt time.Time
	// Sheet is the zero-based position of the exported worksheet; nil for other formats.
	// Its name is private metadata and is never stored.
	Sheet *int
	// Warnings are stable codes about what the conversion changed or could not keep.
	Warnings []string
}

const (
	Queued    = "queued"
	Running   = "running"
	Succeeded = "succeeded"
	Failed    = "failed"
)
