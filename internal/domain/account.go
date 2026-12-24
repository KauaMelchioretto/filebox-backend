package domain

import (
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"strings"
	"time"
)

// Errors of account state, the second factor and account administration.
var (
	// ErrAccountInactive is returned only after valid credentials.
	ErrAccountInactive = errors.New("account inactive")
	// ErrAccountDeleting means the account's removal has started and cannot be undone.
	ErrAccountDeleting = errors.New("account is being deleted")

	// ErrInvalidCode is a wrong, reused or out-of-window TOTP or recovery code.
	ErrInvalidCode = errors.New("invalid verification code")
	// ErrCodeRequired means the account has a second factor and the request carried no code.
	ErrCodeRequired = errors.New("verification code required")
	// ErrChallengeExpired covers unknown, consumed, revoked and expired challenges and enrollments.
	ErrChallengeExpired = errors.New("challenge expired")
	// ErrMFAUnavailable means the key that protects the factor cannot be used. It never
	// downgrades a login to password only.
	ErrMFAUnavailable = errors.New("second factor unavailable")
	// ErrEnrollmentClosed means the server is not accepting new factors.
	ErrEnrollmentClosed  = errors.New("second factor enrollment is closed")
	ErrMFAAlreadyEnabled = errors.New("second factor already enabled")
	ErrMFANotEnabled     = errors.New("second factor not enabled")
	// ErrMFARequiredByPolicy refuses to disable the factor of an account that must have one.
	ErrMFARequiredByPolicy = errors.New("second factor required by policy")
	// ErrMFAEnrollmentRequired refuses administration without the factor the policy demands.
	ErrMFAEnrollmentRequired = errors.New("second factor enrollment required")

	// ErrReauthRequired means the session's last full authentication is not recent enough.
	ErrReauthRequired       = errors.New("recent authentication required")
	ErrSelfOperation        = errors.New("operation not allowed on your own account")
	ErrLastAdmin            = errors.New("the last active administrator cannot be removed")
	ErrAdminManagedByEnv    = errors.New("administrator defined by the server configuration")
	ErrConfirmationMismatch = errors.New("confirmation does not match")
)

// UserStatus is the lifecycle state of an account, independent of its second factor.
type UserStatus string

// The account states. Deleting is final: only the clean-up may touch the account.
const (
	UserActive   UserStatus = "active"
	UserInactive UserStatus = "inactive"
	UserDeleting UserStatus = "deleting"
)

// OrActive returns s, or UserActive when s is empty.
func (s UserStatus) OrActive() UserStatus {
	if s == "" {
		return UserActive
	}
	return s
}

// MFAFactor is a confirmed TOTP factor. A pending enrollment is never stored as one.
type MFAFactor struct {
	ID           string // changes on every activation, so it also versions the factor
	UserID       string
	SealedSecret []byte
	KeyVersion   int
	ConfirmedAt  time.Time
	LastStep     int64 // last accepted 30 s interval; only later ones are accepted
}

// ChallengePurpose limits what a login challenge can be used for.
type ChallengePurpose string

// The purposes of a challenge.
const (
	ChallengeEnroll ChallengePurpose = "enroll"
	ChallengeVerify ChallengePurpose = "verify"
)

// Challenge is the state between a valid password and a full session. It never authorises
// anything but the step named by Purpose. DEK lives only in memory.
type Challenge struct {
	UserID    string
	Purpose   ChallengePurpose
	FactorID  string // factor to verify; "" for ChallengeEnroll
	DEK       []byte
	CreatedAt time.Time
	ExpiresAt time.Time
}

// MFAEnrollment is an unconfirmed factor, kept only in memory.
type MFAEnrollment struct {
	ID        string
	UserID    string
	Secret    []byte
	Replaces  string // factor being replaced, "" for a first activation
	ExpiresAt time.Time
}

// AuditEntry records an administrative action. It holds ids and stable codes only: no
// nicknames, file names, credentials, codes or tokens.
type AuditEntry struct {
	ID               string
	At               time.Time
	ActorID          string // "" for the server itself
	TargetUserID     string
	TargetDocumentID string
	Action           string
	Result           string // "ok" or a problem code
	CorrelationID    string
}

// Audit actions.
const (
	AuditUserDeactivate   = "user.deactivate"
	AuditUserActivate     = "user.activate"
	AuditUserDelete       = "user.delete"
	AuditUserDeleted      = "user.deleted" // clean-up finished
	AuditDocumentDelete   = "document.delete"
	AuditMFASignupCutoff  = "mfa.signup_cutoff"
	AuditResultOK         = "ok"
	RecoveryCodesPerBatch = 10
)

const (
	mfaRecoveryBytes = 10 // 80 bits, 16 base32 characters
	mfaRecoveryGroup = 4
)

// NewMFARecoveryCode returns a single-use code (XXXX-XXXX-XXXX-XXXX) and the hash to store.
func NewMFARecoveryCode() (code string, hash []byte) {
	var b [mfaRecoveryBytes]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err) // crypto/rand never fails on supported platforms
	}
	s := inviteEncoding.EncodeToString(b[:])
	groups := make([]string, 0, len(s)/mfaRecoveryGroup)
	for i := 0; i < len(s); i += mfaRecoveryGroup {
		groups = append(groups, s[i:i+mfaRecoveryGroup])
	}
	return strings.Join(groups, "-"), hashMFARecoveryCode(s)
}

// ParseSecondFactor classifies what a user typed, ignoring spaces and '-': six digits are a
// TOTP code; a recovery code returns its hash. Anything else is ErrInvalidCode and "" is
// ErrCodeRequired.
func ParseSecondFactor(s string) (totp string, recoveryHash []byte, err error) {
	s = strings.ToUpper(strings.Map(func(r rune) rune {
		if r == '-' || r == ' ' || r == '\t' {
			return -1
		}
		return r
	}, s))
	if s == "" {
		return "", nil, ErrCodeRequired
	}
	if len(s) == 6 && strings.Trim(s, "0123456789") == "" {
		return s, nil, nil
	}
	b, err := inviteEncoding.DecodeString(s)
	if err != nil || len(b) != mfaRecoveryBytes {
		return "", nil, ErrInvalidCode
	}
	return "", hashMFARecoveryCode(s), nil
}

func hashMFARecoveryCode(canonical string) []byte {
	sum := sha256.Sum256([]byte("filebox:mfa-recovery:v1:" + canonical))
	return sum[:]
}
