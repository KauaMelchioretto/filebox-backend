// Package domain holds Filebox's entities, value rules and sentinel errors.
// It depends on nothing but the standard library.
package domain

import (
	"crypto/rand"
	"errors"
	"fmt"
	"regexp"
	"time"
	"unicode/utf8"
)

// Sentinel errors. Adapters and use cases wrap them with fmt.Errorf("...: %w", err);
// the HTTP adapter maps them to status codes and problem codes with errors.Is.
var (
	ErrInvalidInput        = errors.New("invalid input")
	ErrNotFound            = errors.New("not found")
	ErrNicknameTaken       = errors.New("nickname taken")
	ErrInvalidCredentials  = errors.New("invalid credentials")
	ErrUnauthorized        = errors.New("unauthorized")
	ErrTooManyAttempts     = errors.New("too many attempts")
	ErrPayloadTooLarge     = errors.New("payload too large")
	ErrUnsupportedEncoding = errors.New("unsupported encoding")
	ErrChecksumMismatch    = errors.New("checksum mismatch")
	ErrOutOfOrder          = errors.New("chunk out of order")
	ErrInsufficientStorage = errors.New("insufficient storage")
	ErrQuotaExceeded       = errors.New("quota exceeded")
	ErrTooManyUploads      = errors.New("too many concurrent uploads")
	// ErrCorrupt means stored content failed authentication (tampering or bit rot).
	ErrCorrupt = errors.New("stored content is corrupt")
)

// RetryAfterError carries how long a caller must wait; it unwraps to ErrTooManyAttempts.
type RetryAfterError struct{ After time.Duration }

func (e *RetryAfterError) Error() string {
	return fmt.Sprintf("too many attempts, retry after %s", e.After)
}
func (e *RetryAfterError) Unwrap() error { return ErrTooManyAttempts }

// OutOfOrderError tells the client which chunk index the server expects next.
type OutOfOrderError struct{ Expected int }

func (e *OutOfOrderError) Error() string {
	return fmt.Sprintf("chunk out of order, expected %d", e.Expected)
}
func (e *OutOfOrderError) Unwrap() error { return ErrOutOfOrder }

// Encoding is how a client's upload bytes are compressed on the wire.
type Encoding string

const (
	EncodingIdentity Encoding = "identity"
	EncodingGzip     Encoding = "gzip"
	EncodingZstd     Encoding = "zstd"
)

// ParseEncoding accepts "", "identity", "gzip" and "zstd" (case-sensitive per RFC 9110 tokens
// are case-insensitive, so callers should lower-case first).
func ParseEncoding(s string) (Encoding, error) {
	switch s {
	case "", string(EncodingIdentity):
		return EncodingIdentity, nil
	case string(EncodingGzip):
		return EncodingGzip, nil
	case string(EncodingZstd):
		return EncodingZstd, nil
	}
	return "", fmt.Errorf("%w: %q", ErrUnsupportedEncoding, s)
}

// User is an account. PasswordHash is an encoded Argon2id hash; WrappedKey is the user's
// data encryption key (DEK) sealed with a key derived from the password.
type User struct {
	ID           string
	Nickname     string
	PasswordHash string
	WrappedKey   []byte
	CreatedAt    time.Time
}

// Document is what the repository stores. Name, MIME type and SHA-256 live only inside
// SealedMeta (encrypted), so the database alone reveals sizes and dates, nothing else.
type Document struct {
	ID             string
	OwnerID        string
	SealedMeta     []byte
	Size           int64 // original bytes
	CompressedSize int64 // zstd stream bytes (what is sent with Content-Encoding: zstd)
	StoredSize     int64 // bytes on disk after encryption
	CreatedAt      time.Time
}

// DocumentMeta is the plaintext of Document.SealedMeta.
type DocumentMeta struct {
	Name     string `json:"name"`
	MimeType string `json:"mime_type"`
	SHA256   string `json:"sha256"`
}

// DocumentView is a decrypted document as use cases return it.
type DocumentView struct {
	ID             string
	Name           string
	MimeType       string
	SHA256         string
	Size           int64
	CompressedSize int64
	StoredSize     int64
	CreatedAt      time.Time
}

// Usage summarises what a user stores.
type Usage struct {
	Documents     int64
	OriginalBytes int64
	StoredBytes   int64
	QuotaBytes    int64 // 0 = unlimited
}

// Session is an authenticated login. DEK is the unwrapped data key; it lives only in memory.
type Session struct {
	UserID    string
	Nickname  string
	DEK       []byte
	CreatedAt time.Time
	ExpiresAt time.Time // absolute expiry
}

// Ticket is a single-use download authorisation.
type Ticket struct {
	UserID     string
	DocumentID string
	DEK        []byte
	ExpiresAt  time.Time
}

var nicknameRe = regexp.MustCompile(`^[A-Za-z0-9_.-]{3,32}$`)

// ValidateCredentials enforces the nickname and password rules of the API contract.
func ValidateCredentials(nickname, password string) error {
	if !nicknameRe.MatchString(nickname) {
		return fmt.Errorf("%w: nickname must be 3-32 characters of letters, digits, '_', '.' or '-'", ErrInvalidInput)
	}
	n := utf8.RuneCountInString(password)
	if n < 8 || n > 128 {
		return fmt.Errorf("%w: password must be 8-128 characters", ErrInvalidInput)
	}
	return nil
}

// ValidateFileName enforces 1-255 characters, valid UTF-8, no control characters and no path separators.
func ValidateFileName(name string) error {
	if name == "" || !utf8.ValidString(name) || utf8.RuneCountInString(name) > 255 {
		return fmt.Errorf("%w: name must be 1-255 characters of valid UTF-8", ErrInvalidInput)
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f || r == '/' || r == '\\' {
			return fmt.Errorf("%w: name contains a forbidden character", ErrInvalidInput)
		}
	}
	if name == "." || name == ".." {
		return fmt.Errorf("%w: invalid name", ErrInvalidInput)
	}
	return nil
}

var uuidRe = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

// NewID returns a random UUID v4 string.
func NewID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err) // crypto/rand never fails on supported platforms
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// ValidID reports whether s is a lower-case UUID v4 as NewID produces.
func ValidID(s string) bool { return uuidRe.MatchString(s) }
