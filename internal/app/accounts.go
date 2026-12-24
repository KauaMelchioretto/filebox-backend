package app

import (
	"context"
	"sync"
	"time"

	"github.com/KauaMelchioretto/filebox-backend/internal/domain"
)

// MFARepository persists confirmed factors, recovery codes and the enrollment policy.
type MFARepository interface {
	// Factor returns the user's confirmed factor; domain.ErrNotFound when there is none.
	Factor(ctx context.Context, userID string) (domain.MFAFactor, error)
	// Activate stores f with a fresh batch of recovery codes and clears the reminder, all in
	// one transaction. replaces is the factor f takes over ("" when none may exist): any
	// other current state returns domain.ErrMFAAlreadyEnabled and changes nothing.
	Activate(ctx context.Context, f domain.MFAFactor, replaces string, codeHashes [][]byte) error
	// AdvanceStep consumes a TOTP interval: it succeeds only while factorID is still the
	// user's factor and step is later than the last accepted one, else domain.ErrInvalidCode.
	AdvanceStep(ctx context.Context, userID, factorID string, step int64) error
	// ConsumeRecoveryCode uses a code of factorID once and returns how many are left;
	// domain.ErrInvalidCode when it is unknown, used or of another factor.
	ConsumeRecoveryCode(ctx context.Context, userID, factorID string, hash []byte, at time.Time) (left int, err error)
	// RecoveryCodesLeft counts the unused codes of the user's factor (0 without a factor).
	RecoveryCodesLeft(ctx context.Context, userID string) (int, error)
	// ReplaceRecoveryCodes swaps every code of factorID for a new batch; domain.ErrMFANotEnabled.
	ReplaceRecoveryCodes(ctx context.Context, userID, factorID string, codeHashes [][]byte) error
	// Disable removes the factor and its codes and sets the next reminder; domain.ErrMFANotEnabled.
	Disable(ctx context.Context, userID, factorID string, remindAfter time.Time) error
	// SetRemindAfter postpones the reminder; domain.ErrNotFound.
	SetRemindAfter(ctx context.Context, userID string, at time.Time) error

	// SignupCutoff returns since when new accounts must enroll; ok is false before the cutoff.
	SignupCutoff(ctx context.Context) (since time.Time, ok bool, err error)
	// StartSignupCutoff sets the cutoff once and audits it; later calls change nothing and
	// return false. Users created afterwards get MFARequiredAtSignup in their own insert.
	StartSignupCutoff(ctx context.Context, at time.Time) (started bool, err error)

	// FactorsWithOldKey lists factors sealed with a key version other than current.
	FactorsWithOldKey(ctx context.Context, current int) ([]domain.MFAFactor, error)
	// Reseal replaces the sealed secret of f with sealed while it still equals f.SealedSecret.
	Reseal(ctx context.Context, f domain.MFAFactor, sealed []byte, keyVersion int) error
}

// MFASealer encrypts TOTP secrets with versioned server keys kept outside the database,
// binding each one to its user and factor.
type MFASealer interface {
	// Available reports whether new secrets can be sealed.
	Available() bool
	CurrentVersion() int
	// Seal and Open return domain.ErrMFAUnavailable when the key is missing or does not match.
	Seal(userID, factorID string, secret []byte) (sealed []byte, keyVersion int, err error)
	Open(userID, factorID string, keyVersion int, sealed []byte) ([]byte, error)
}

// TOTP implements RFC 6238 with SHA-1, six digits and 30 s intervals.
type TOTP interface {
	// NewSecret returns 20 random bytes.
	NewSecret() ([]byte, error)
	// Match returns the interval code belongs to, looking at the one of at and one on each side.
	Match(secret []byte, code string, at time.Time) (step int64, ok bool)
	// Encode returns the secret in base32 without padding, for manual entry.
	Encode(secret []byte) string
	// URI returns the otpauth://totp/ provisioning URI with the issuer "Filebox".
	URI(secret []byte, account string) string
}

// ChallengeStore keeps login challenges in memory, keyed by an opaque token.
type ChallengeStore interface {
	// Create takes ownership of c.DEK. A user keeps a few challenges: the oldest is dropped.
	// A full store returns domain.ErrTooManyAttempts.
	Create(c domain.Challenge) (token string, err error)
	// Get returns a copy (with its own DEK) without consuming the challenge. An unknown,
	// expired or consumed token, or another purpose, is domain.ErrChallengeExpired.
	Get(token string, purpose domain.ChallengePurpose) (domain.Challenge, error)
	// Take consumes the challenge: of concurrent calls only one succeeds. Errors as Get.
	Take(token string, purpose domain.ChallengePurpose) (domain.Challenge, error)
	// Fail counts a wrong code and drops the challenge when it reaches the attempt limit.
	Fail(token string)
	DeleteUser(userID string) int
}

// EnrollmentStore keeps unconfirmed factors in memory, at most one per user.
type EnrollmentStore interface {
	// Put takes ownership of e.Secret and replaces the user's previous enrollment. A full
	// store returns domain.ErrTooManyAttempts.
	Put(e domain.MFAEnrollment) error
	// Get returns a copy; domain.ErrChallengeExpired when unknown, expired or of another user.
	Get(userID, id string) (domain.MFAEnrollment, error)
	// Fail counts a wrong code and drops the enrollment when it reaches the attempt limit.
	Fail(userID, id string)
	DeleteUser(userID string) int
}

// PendingBlob is a blob no document references any more and whose file must be deleted.
type PendingBlob struct{ BlobID, OwnerID string }

// AccountRepository persists account state changes, their clean-up and the audit trail.
// Every state change and its audit entry commit together.
type AccountRepository interface {
	// SetStatus moves an account between active and inactive; repeating a state is a no-op.
	// Errors: domain.ErrNotFound, domain.ErrAccountDeleting, domain.ErrLastAdmin.
	SetStatus(ctx context.Context, id string, status domain.UserStatus, e domain.AuditEntry) error
	// BeginDeletion makes the account permanently unusable in one transaction: status
	// deleting, credentials and keys wiped, factors, codes, documents and conversions
	// removed, its unused invites revoked and its blobs queued. Repeating it is a no-op.
	// Errors: domain.ErrNotFound, domain.ErrLastAdmin.
	BeginDeletion(ctx context.Context, id string, e domain.AuditEntry) error
	// PendingBlobs lists up to limit queued blobs, oldest first.
	PendingBlobs(ctx context.Context, limit int) ([]PendingBlob, error)
	// PendingBlobsOf counts the queued blobs of one owner.
	PendingBlobsOf(ctx context.Context, ownerID string) (int, error)
	// BlobDeleted removes blobID from the queue; unknown ids are ignored.
	BlobDeleted(ctx context.Context, blobID string) error
	// PostponeBlob moves blobID to the end of the queue after a failure.
	PostponeBlob(ctx context.Context, blobID string, at time.Time) error
	// FinishDeletions removes accounts in deleting with nothing queued, audits each one and
	// returns their ids.
	FinishDeletions(ctx context.Context, at time.Time) ([]string, error)
	// DeleteDocument removes a document of ownerID and queues its blob when it was the last
	// reference. A document of another owner is domain.ErrNotFound and changes nothing.
	DeleteDocument(ctx context.Context, ownerID, documentID string, e domain.AuditEntry) error
	// RecordAudit stores a refused or failed action.
	RecordAudit(ctx context.Context, e domain.AuditEntry) error
}

// AdminAuthorizer is the central access decision for administration.
type AdminAuthorizer interface {
	// AuthorizeAdmin checks, against current data, that the session's user is an active admin
	// with the factor the policy demands. Errors: domain.ErrUnauthorized,
	// domain.ErrForbidden, domain.ErrMFAEnrollmentRequired.
	AuthorizeAdmin(ctx context.Context, sess domain.Session) error
	// RequireRecentAuth returns domain.ErrReauthRequired unless the session authenticated
	// (password and factor) within the configured interval.
	RequireRecentAuth(sess domain.Session) error
}

// Revoker ends everything a user could still act with. Callers hold the user's AccountLocks
// entry, so no login can slip in between a state change and the revocation.
type Revoker struct {
	Sessions    SessionStore
	Challenges  ChallengeStore
	Enrollments EnrollmentStore
	Tickets     TicketStore
	Uploads     *UploadService
}

// Credentials revokes challenges, pending enrollments, tickets and every session except the
// one of exceptToken ("" keeps none). Uploads continue under the user's next session.
func (r *Revoker) Credentials(userID, exceptToken string) {
	r.Sessions.DeleteUser(userID, exceptToken)
	r.Tickets.DeleteUser(userID)
	if r.Challenges != nil {
		r.Challenges.DeleteUser(userID)
	}
	if r.Enrollments != nil {
		r.Enrollments.DeleteUser(userID)
	}
}

// All revokes the user's credentials and aborts their uploads.
func (r *Revoker) All(userID string) {
	r.Credentials(userID, "")
	if r.Uploads != nil {
		r.Uploads.AbortUser(userID)
	}
}

// AccountLocks serialises credential and state changes of one account. A single process owns
// each data directory, so an in-memory lock is enough. Hold it only around the final
// re-check and commit, never while hashing a password. The zero value is ready to use.
type AccountLocks struct {
	mu sync.Mutex
	m  map[string]*accountLock
}

type accountLock struct {
	mu   sync.Mutex
	refs int
}

// Lock locks userID and returns the function that unlocks it.
func (l *AccountLocks) Lock(userID string) (unlock func()) {
	l.mu.Lock()
	if l.m == nil {
		l.m = make(map[string]*accountLock)
	}
	e := l.m[userID]
	if e == nil {
		e = &accountLock{}
		l.m[userID] = e
	}
	e.refs++
	l.mu.Unlock()
	e.mu.Lock()
	return func() {
		e.mu.Unlock()
		l.mu.Lock()
		defer l.mu.Unlock()
		if e.refs--; e.refs == 0 {
			delete(l.m, userID)
		}
	}
}
