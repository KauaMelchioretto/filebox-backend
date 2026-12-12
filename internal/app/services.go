package app

import (
	"io"
	"time"

	"github.com/KauaMelchioretto/filebox-backend/internal/domain"
)

// This file fixes the types of the use-case API that internal/adapter/httpapi drives.
// The services are implemented in auth.go, documents.go and uploads.go.

// Limits configures the document use cases.
type Limits struct {
	MaxUploadBytes   int64         // max original (uncompressed) bytes per document; 0 = unlimited
	QuotaBytes       int64         // max stored bytes per user; 0 = unlimited
	MinFreeBytes     uint64        // refuse/abort writes that would leave less free space
	ChunkSize        int64         // resumable upload chunk size; <= 0 means 8 MiB
	UploadTTL        time.Duration // idle time after which an upload session is discarded; <= 0 means 1 h
	MaxUploadsUser   int           // concurrent upload sessions per user; <= 0 = unlimited
	MaxUploadsGlobal int           // concurrent upload sessions overall; <= 0 = unlimited
	TicketTTL        time.Duration // download ticket lifetime; <= 0 means 1 min
}

// AuthConfig configures authentication.
type AuthConfig struct {
	SessionMaxAge time.Duration // absolute token lifetime
	MaxFailures   int           // failed logins per nickname before lock-out; <= 0 disables lock-out
	LockoutBase   time.Duration // first lock-out; doubles per further failure, capped at LockoutMax
	LockoutMax    time.Duration // 0 = no cap
}

// LoginResult is what a successful login returns.
type LoginResult struct {
	Token     string
	ExpiresAt time.Time
}

// UploadInput describes an incoming document stream.
type UploadInput struct {
	Name     string
	MimeType string          // defaults to application/octet-stream
	Encoding domain.Encoding // how Body is compressed on the wire; "" means identity
	Size     int64           // declared original size, -1 if unknown; enforced when >= 0
	SHA256   string          // expected hex SHA-256 of the original bytes; "" to skip
}

// UploadState is the progress of a resumable upload.
type UploadState struct {
	ID            string
	ChunkSize     int64
	NextIndex     int
	ReceivedBytes int64
	ExpiresAt     time.Time
}

// Content is a document stream ready to send. Exactly one representation is returned:
// when Encoding is domain.EncodingZstd, Body is the stored zstd stream and Length is
// CompressedSize; otherwise Body is the original bytes and Length is Size.
type Content struct {
	Document domain.DocumentView
	Encoding domain.Encoding
	Length   int64
	Body     io.ReadCloser
}

// clockNow reads c, falling back to the system clock when c is nil.
func clockNow(c Clock) time.Time {
	if c == nil {
		return time.Now()
	}
	return c.Now()
}
