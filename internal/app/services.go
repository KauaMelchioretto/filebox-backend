package app

import (
	"fmt"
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
	// DefaultMaxDocuments is the document limit of a user without its own; 0 allows none,
	// < 0 is unlimited. It is enforced only when DocumentService.Users is set.
	DefaultMaxDocuments int
}

// RegistrationMode says who may register. The zero value behaves as RegistrationInvite.
type RegistrationMode string

const (
	RegistrationInvite RegistrationMode = "invite" // a valid invite code is required
	RegistrationOpen   RegistrationMode = "open"   // anyone may register
)

// ParseRegistrationMode accepts "invite" and "open".
func ParseRegistrationMode(s string) (RegistrationMode, error) {
	switch RegistrationMode(s) {
	case RegistrationInvite, RegistrationOpen:
		return RegistrationMode(s), nil
	}
	return "", fmt.Errorf("%w: registration mode %q, want invite or open", domain.ErrInvalidInput, s)
}

// InviteInfo is an invite as an admin lists it.
type InviteInfo struct {
	Invite         domain.Invite
	UsedByNickname string // "" while unused
	Suspended      bool   // cannot be used while the admin who created it is not active
}

// CreatedInvite is a new invite with its code, which is never retrievable again.
type CreatedInvite struct {
	Invite domain.Invite
	Code   string
}

// UserSummary is a user with its usage as an admin lists it.
type UserSummary struct {
	User        domain.User
	Documents   int64
	StoredBytes int64
}

// AuthConfig configures authentication.
type AuthConfig struct {
	Registration  RegistrationMode // "" = RegistrationInvite
	SessionMaxAge time.Duration    // absolute token lifetime
	MaxFailures   int              // failed logins per nickname before lock-out; <= 0 disables lock-out
	LockoutBase   time.Duration    // first lock-out; doubles per further failure, capped at LockoutMax
	LockoutMax    time.Duration    // 0 = no cap

	// The second factor policy. The one for new accounts is a cutoff kept in the database
	// (MFARepository.SignupCutoff).
	MFAEnrollment   bool // new factors may be configured
	MFAReminders    bool // accounts that may choose are reminded
	MFARequireAdmin bool // administrators must have a factor
}

// Registration is a new user with its recovery key, which is shown once and never stored.
type Registration struct {
	domain.User
	RecoveryKey string
	// EnrollmentRequired means the account must configure its second factor first. Challenge
	// allows that; it is zero when none could be created, and a login gives another.
	EnrollmentRequired bool
	Challenge          LoginResult
}

// LoginResult answers a valid password: a session with LoginAuthenticated, otherwise a
// challenge that is only good for the step named by Status.
type LoginResult struct {
	Status LoginStatus

	Token     string
	ExpiresAt time.Time

	ChallengeToken string
	ExpiresIn      time.Duration // of the challenge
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
