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
}

const (
	Queued    = "queued"
	Running   = "running"
	Succeeded = "succeeded"
	Failed    = "failed"
)
