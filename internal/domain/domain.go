// Package domain holds Filebox's entities, value rules and sentinel errors.
// It depends on nothing but the standard library.
package domain

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"errors"
	"fmt"
	"regexp"
	"strings"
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
	ErrForbidden           = errors.New("forbidden")
	ErrInvalidInvite       = errors.New("invalid invite")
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

// The supported upload encodings.
const (
	EncodingIdentity Encoding = "identity"
	EncodingGzip     Encoding = "gzip"
	EncodingZstd     Encoding = "zstd"
)

// ParseEncoding accepts "" (as identity), "identity", "gzip" and "zstd". It is case-sensitive,
// while RFC 9110 content codings are case-insensitive, so callers lower-case first.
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
	// RecoveryWrappedKey is the same DEK sealed with a key derived from the recovery key;
	// nil for a user without one (created before v0.3).
	RecoveryWrappedKey []byte
	CreatedAt          time.Time
	Role               Role
	MaxDocuments       *int // nil = the configured default
	Status             UserStatus
	// MFARequiredAtSignup is fixed when the account is created and never changes.
	MFARequiredAtSignup bool
	MFARemindAfter      time.Time // zero = the reminder is due
}

// Credentials are the columns of a user that change together when a password or recovery
// key changes.
type Credentials struct {
	PasswordHash       string
	WrappedKey         []byte
	RecoveryWrappedKey []byte // nil = no recovery key
}

// Credentials returns u's current credentials.
func (u User) Credentials() Credentials {
	return Credentials{PasswordHash: u.PasswordHash, WrappedKey: u.WrappedKey, RecoveryWrappedKey: u.RecoveryWrappedKey}
}

// recoveryKeyBytes is the entropy of a recovery key; recoveryKeyGroup is the length of each
// '-'-separated group of its base32 text.
const (
	recoveryKeyBytes = 32
	recoveryKeyGroup = 8
)

// NewRecoveryKey returns a random recovery key: 32 bytes, base32 without padding, upper case,
// in groups of 8 characters separated by '-'.
func NewRecoveryKey() string {
	var b [recoveryKeyBytes]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err) // crypto/rand never fails on supported platforms
	}
	return formatRecoveryKey(inviteEncoding.EncodeToString(b[:]))
}

// ParseRecoveryKey normalises a recovery key typed by a user (spaces and '-' removed, upper
// case) and returns it in the canonical form NewRecoveryKey produces. A key NewRecoveryKey
// cannot have produced returns ErrInvalidCredentials.
func ParseRecoveryKey(s string) (string, error) {
	s = strings.ToUpper(strings.Map(func(r rune) rune {
		if r == '-' || r == ' ' || r == '\t' {
			return -1
		}
		return r
	}, s))
	b, err := inviteEncoding.DecodeString(s)
	if err != nil || len(b) != recoveryKeyBytes {
		return "", ErrInvalidCredentials
	}
	clear(b)
	return formatRecoveryKey(s), nil
}

func formatRecoveryKey(s string) string {
	var sb strings.Builder
	sb.Grow(len(s) + len(s)/recoveryKeyGroup)
	for i := 0; i < len(s); i += recoveryKeyGroup {
		if i > 0 {
			sb.WriteByte('-')
		}
		sb.WriteString(s[i:min(i+recoveryKeyGroup, len(s))])
	}
	return sb.String()
}

// Role is what a user may do. The zero value behaves as RoleUser.
type Role string

// The roles a user can have.
const (
	RoleUser  Role = "user"
	RoleAdmin Role = "admin"
)

// ParseRole accepts "user" and "admin".
func ParseRole(s string) (Role, error) {
	switch Role(s) {
	case RoleUser, RoleAdmin:
		return Role(s), nil
	}
	return "", fmt.Errorf("%w: unknown role %q", ErrInvalidInput, s)
}

// OrUser returns r, or RoleUser when r is empty.
func (r Role) OrUser() Role {
	if r == "" {
		return RoleUser
	}
	return r
}

// DocumentLimit returns how many documents u may keep: unlimited for admins, MaxDocuments
// when set, def otherwise. A negative def means unlimited.
func (u User) DocumentLimit(def int) (limit int, unlimited bool) {
	switch {
	case u.Role == RoleAdmin:
		return 0, true
	case u.MaxDocuments != nil:
		return *u.MaxDocuments, false
	case def < 0:
		return 0, true
	}
	return def, false
}

// Invite authorises one registration. Only the SHA-256 of the code is stored.
type Invite struct {
	ID        string
	CodeHash  []byte
	CreatedBy string
	CreatedAt time.Time
	ExpiresAt time.Time
	UsedBy    string    // "" while unused
	UsedAt    time.Time // zero while unused
	RevokedAt time.Time // zero while not revoked
}

// inviteEncoding is base32 (RFC 4648) without padding: 16 bytes give 26 characters.
var inviteEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

const inviteCodeBytes = 16

// NewInviteCode returns a random invite code for the user and the hash to store.
func NewInviteCode() (code string, hash []byte) {
	var b [inviteCodeBytes]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err) // crypto/rand never fails on supported platforms
	}
	code = inviteEncoding.EncodeToString(b[:])
	return code, HashInviteCode(code)
}

// ParseInviteCode normalises code (trims spaces, upper-cases) and returns its hash.
// A code that NewInviteCode cannot have produced returns ErrInvalidInvite.
func ParseInviteCode(code string) ([]byte, error) {
	code = strings.ToUpper(strings.TrimSpace(code))
	b, err := inviteEncoding.DecodeString(code)
	if err != nil || len(b) != inviteCodeBytes {
		return nil, ErrInvalidInvite
	}
	return HashInviteCode(code), nil
}

// HashInviteCode returns the SHA-256 of an already normalised code.
func HashInviteCode(code string) []byte {
	sum := sha256.Sum256([]byte(code))
	return sum[:]
}

// Document is what the repository stores. Name, MIME type and SHA-256 live only inside
// SealedMeta (encrypted), so the database alone reveals sizes and dates, nothing else.
//
// Deduplication: documents of one owner with identical content share one blob. BlobID names
// that blob (and derives its key); it equals ID for the document that wrote it and for every
// document stored before v0.3. DedupKey is HMAC-SHA256(HKDF(DEK), SHA-256 of the original
// bytes): equal content of one owner gives equal keys, while the database never holds a
// plaintext content hash and keys of different users never match. Nil for old documents.
type Document struct {
	ID             string
	OwnerID        string
	BlobID         string // "" is treated as ID (see StorageID)
	DedupKey       []byte
	SealedMeta     []byte
	Size           int64 // original bytes
	CompressedSize int64 // zstd stream bytes (what is sent with Content-Encoding: zstd)
	StoredSize     int64 // bytes on disk after encryption (of the shared blob)
	CreatedAt      time.Time
}

// StorageID returns the id of the blob holding d's content: BlobID, or ID when it is unset.
func (d Document) StorageID() string {
	if d.BlobID == "" {
		return d.ID
	}
	return d.BlobID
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
	// Deduplicated is set on an upload that reused a blob the user already stored.
	Deduplicated bool
}

// Usage summarises what a user stores.
type Usage struct {
	Documents     int64
	OriginalBytes int64
	StoredBytes   int64 // each distinct blob counted once
	QuotaBytes    int64 // 0 = unlimited
}

// Session is an authenticated login. DEK is the unwrapped data key; it lives only in memory.
type Session struct {
	UserID    string
	Nickname  string
	Role      Role
	DEK       []byte
	CreatedAt time.Time
	ExpiresAt time.Time // absolute expiry
	// ReauthAt is when the password (and the factor, if any) were last verified.
	ReauthAt time.Time
	// RecoveryAt is when a recovery code last stood in for the authenticator; zero if never.
	RecoveryAt time.Time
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
	return ValidatePassword(password)
}

// ValidatePassword enforces the password rule of the API contract (8-128 characters).
func ValidatePassword(password string) error {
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
