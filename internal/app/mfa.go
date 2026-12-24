package app

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/KauaMelchioretto/filebox-backend/internal/domain"
)

const (
	verifyChallengeTTL = 5 * time.Minute
	enrollmentTTL      = 10 * time.Minute // of the enrollment challenge and of the pending secret
	mfaReminderDelay   = 7 * 24 * time.Hour
	reauthWindow       = 5 * time.Minute
	// recoveryGrace is how long a recovery code used to sign in also authorises replacing the
	// authenticator, so that a user who lost the phone does not spend a second code.
	recoveryGrace = 10 * time.Minute

	// Wrong second factors lock the account on their own counter: a valid password or a new
	// challenge never resets it.
	factorMaxFailures = 5
	factorLockoutBase = time.Minute
	factorLockoutMax  = 15 * time.Minute

	// fullStoreRetry is what a caller waits when the challenge or enrollment store is full.
	fullStoreRetry = time.Minute
)

var _ AdminAuthorizer = (*AuthService)(nil)

// LoginStatus is what follows a valid password.
type LoginStatus string

// The answers to a valid password. Only LoginAuthenticated comes with a session.
const (
	LoginAuthenticated      LoginStatus = "authenticated"
	LoginEnrollmentRequired LoginStatus = "enrollment_required"
	LoginMFARequired        LoginStatus = "mfa_required"
)

// MFASetup is a pending authenticator, shown once.
type MFASetup struct {
	ID        string
	Secret    string // base32
	URI       string
	Account   string
	ExpiresIn time.Duration
}

// VerifiedLogin is a login finished with the second factor.
type VerifiedLogin struct {
	LoginResult
	RecoveryCodeUsed  bool
	RecoveryCodesLeft int // meaningful only with RecoveryCodeUsed
}

// ActivatedMFA is the new session and the recovery codes, shown once, of an activated factor.
type ActivatedMFA struct {
	LoginResult
	RecoveryCodes []string
}

// MFAState is the second factor of an account as its owner sees it.
type MFAState struct {
	Available         bool // new authenticators can be configured now
	Enabled           bool
	Required          bool
	CanDisable        bool
	ReminderDue       bool
	ConfirmedAt       time.Time // zero unless Enabled
	RecoveryCodesLeft int
}

// loginStep is the only decision of what a valid password gives access to; login,
// registration, /v1/me and administration all use it. It returns the confirmed factor with
// LoginMFARequired and domain.ErrAccountInactive for an account that is not active.
func (s *AuthService) loginStep(ctx context.Context, u domain.User) (LoginStatus, domain.MFAFactor, error) {
	if u.Status.OrActive() != domain.UserActive {
		return "", domain.MFAFactor{}, domain.ErrAccountInactive
	}
	if s.MFA == nil {
		return LoginAuthenticated, domain.MFAFactor{}, nil
	}
	f, err := s.MFA.Factor(ctx, u.ID)
	switch {
	case err == nil:
		return LoginMFARequired, f, nil
	case !errors.Is(err, domain.ErrNotFound):
		return "", domain.MFAFactor{}, fmt.Errorf("read second factor: %w", err)
	case s.mfaRequired(u):
		return LoginEnrollmentRequired, domain.MFAFactor{}, nil
	}
	return LoginAuthenticated, domain.MFAFactor{}, nil
}

// mfaRequired reports whether the policy demands a factor of u.
func (s *AuthService) mfaRequired(u domain.User) bool {
	return s.MFA != nil && (u.MFARequiredAtSignup || u.Role == domain.RoleAdmin && s.Config.MFARequireAdmin)
}

// enrollmentOpen reports whether new factors can be configured now.
func (s *AuthService) enrollmentOpen() bool {
	return s.MFA != nil && s.Config.MFAEnrollment && s.Sealer.Available()
}

// account is a user read again under its lock, with what the server demands of it.
type account struct {
	user   domain.User
	step   LoginStatus
	factor domain.MFAFactor // zero unless step is LoginMFARequired
	unlock func()
}

// lockAccount locks userID and reads its current state. alive, when set, runs first under the
// lock and confirms that the credential the caller presented was not revoked meanwhile. On
// success the caller must call unlock.
func (s *AuthService) lockAccount(ctx context.Context, userID string, alive func() error) (_ account, err error) {
	unlock := s.lock(userID)
	defer func() {
		if err != nil {
			unlock()
		}
	}()
	if alive != nil {
		if err := alive(); err != nil {
			return account{}, err
		}
	}
	u, err := s.Users.GetByID(ctx, userID)
	if errors.Is(err, domain.ErrNotFound) {
		return account{}, domain.ErrInvalidCredentials
	}
	if err != nil {
		return account{}, fmt.Errorf("look up user: %w", err)
	}
	step, factor, err := s.loginStep(ctx, u)
	if err != nil {
		return account{}, err
	}
	return account{user: u, step: step, factor: factor, unlock: unlock}, nil
}

// lockSession is lockAccount for the session of token, whose password was just verified
// against u outside the lock.
func (s *AuthService) lockSession(ctx context.Context, u domain.User, token string) (account, error) {
	a, err := s.lockAccount(ctx, u.ID, s.sessionAlive(token))
	if err != nil {
		return account{}, err
	}
	if !samePassword(a.user, u) {
		a.unlock()
		return account{}, domain.ErrInvalidCredentials
	}
	return a, nil
}

func (s *AuthService) sessionAlive(token string) func() error {
	return func() error {
		sess, err := s.Sessions.Get(token)
		clear(sess.DEK)
		if err != nil {
			return fmt.Errorf("resolve token: %w", err)
		}
		return nil
	}
}

// lockChallenge is lockAccount for a login challenge, which must still match the account's
// state. The returned challenge has its own DEK, which the caller wipes.
func (s *AuthService) lockChallenge(ctx context.Context, token string, purpose domain.ChallengePurpose) (account, domain.Challenge, error) {
	if s.MFA == nil {
		return account{}, domain.Challenge{}, domain.ErrChallengeExpired
	}
	c, err := s.Challenges.Get(token, purpose)
	if err != nil {
		return account{}, domain.Challenge{}, fmt.Errorf("resolve challenge: %w", err)
	}
	clear(c.DEK) // only the user id was needed; read it again under the lock
	a, err := s.lockAccount(ctx, c.UserID, func() (err error) {
		c, err = s.Challenges.Get(token, purpose)
		return err
	})
	if err != nil {
		clear(c.DEK)
		return account{}, domain.Challenge{}, fmt.Errorf("resolve challenge: %w", err)
	}
	want := LoginMFARequired
	if purpose == domain.ChallengeEnroll {
		want = LoginEnrollmentRequired
	}
	if a.step != want || a.factor.ID != c.FactorID {
		a.unlock()
		clear(c.DEK)
		return account{}, domain.Challenge{}, domain.ErrChallengeExpired
	}
	return a, c, nil
}

// lock serialises credential and state changes of one account.
func (s *AuthService) lock(userID string) (unlock func()) {
	if s.Locks != nil {
		return s.Locks.Lock(userID)
	}
	return s.ownLocks.Lock(userID)
}

// revoke ends every session of the user but the one of exceptToken, with their pending
// challenges, enrollments and tickets. The caller holds the account lock.
func (s *AuthService) revoke(userID, exceptToken string) {
	if s.Revoker != nil {
		s.Revoker.Credentials(userID, exceptToken)
		return
	}
	s.Sessions.DeleteUser(userID, exceptToken)
}

// revokePending ends challenges, enrollments and tickets but keeps the sessions. The caller
// holds the account lock.
func (s *AuthService) revokePending(userID string) {
	if s.Revoker != nil {
		s.Revoker.Tickets.DeleteUser(userID)
	}
	if s.MFA != nil {
		s.Challenges.DeleteUser(userID)
		s.Enrollments.DeleteUser(userID)
	}
}

// samePassword reports whether the password verified against b is still the one of a.
func samePassword(a, b domain.User) bool {
	return a.PasswordHash == b.PasswordHash && bytes.Equal(a.WrappedKey, b.WrappedKey)
}

// newChallenge stores a challenge for the step a needs. It takes ownership of dek on success.
func (s *AuthService) newChallenge(a account, dek []byte) (LoginResult, error) {
	purpose, ttl := domain.ChallengeVerify, verifyChallengeTTL
	if a.step == LoginEnrollmentRequired {
		purpose, ttl = domain.ChallengeEnroll, enrollmentTTL
	}
	now := clockNow(s.Clock)
	token, err := s.Challenges.Create(domain.Challenge{
		UserID: a.user.ID, Purpose: purpose, FactorID: a.factor.ID, DEK: dek,
		CreatedAt: now, ExpiresAt: now.Add(ttl),
	})
	if err != nil {
		return LoginResult{}, fmt.Errorf("create challenge: %w", storeError(err))
	}
	return LoginResult{Status: a.step, ChallengeToken: token, ExpiresIn: ttl}, nil
}

// storeError tells the caller of a full store when to try again.
func storeError(err error) error {
	if errors.Is(err, domain.ErrTooManyAttempts) {
		return &domain.RetryAfterError{After: fullStoreRetry}
	}
	return err
}

// openFactor decrypts the secret of f, which the caller wipes.
func (s *AuthService) openFactor(f domain.MFAFactor) ([]byte, error) {
	secret, err := s.Sealer.Open(f.UserID, f.ID, f.KeyVersion, f.SealedSecret)
	if err != nil {
		return nil, fmt.Errorf("open second factor: %w", err)
	}
	return secret, nil
}

// useSecondFactor checks a TOTP or recovery code against f and consumes it. A wrong code counts
// towards the account's own lock-out, which only an accepted one resets. recovery tells that a
// recovery code was used and left how many remain. The caller holds the account lock.
// Errors: domain.ErrCodeRequired, domain.ErrInvalidCode, domain.ErrMFAUnavailable,
// *domain.RetryAfterError.
func (s *AuthService) useSecondFactor(ctx context.Context, f domain.MFAFactor, code string) (recovery bool, left int, err error) {
	digits, hash, err := domain.ParseSecondFactor(code)
	if errors.Is(err, domain.ErrCodeRequired) {
		return false, 0, err
	}
	now := clockNow(s.Clock)
	if wait := s.factorLockedFor(f.UserID, now); wait > 0 {
		return false, 0, &domain.RetryAfterError{After: wait}
	}
	// Opened for recovery codes too: without the server key the account stays closed.
	secret, openErr := s.openFactor(f)
	if openErr != nil {
		return false, 0, openErr
	}
	defer clear(secret)
	switch {
	case err != nil:
	case digits != "":
		step, ok := s.TOTP.Match(secret, digits, now)
		if !ok {
			err = domain.ErrInvalidCode
			break
		}
		err = s.MFA.AdvanceStep(ctx, f.UserID, f.ID, step)
	default:
		recovery = true
		left, err = s.MFA.ConsumeRecoveryCode(ctx, f.UserID, f.ID, hash, now)
	}
	if errors.Is(err, domain.ErrInvalidCode) {
		s.recordFactorFailure(f.UserID, now)
		return false, 0, domain.ErrInvalidCode
	}
	if err != nil {
		return false, 0, fmt.Errorf("consume second factor: %w", err)
	}
	s.resetFactorFailures(f.UserID)
	return recovery, left, nil
}

// checkSecondFactor consumes code when a has a factor and does nothing otherwise.
func (s *AuthService) checkSecondFactor(ctx context.Context, a account, code string) (recovery bool, err error) {
	if a.step != LoginMFARequired {
		return false, nil
	}
	recovery, _, err = s.useSecondFactor(ctx, a.factor, code)
	return recovery, err
}

// VerifyChallenge finishes a login: it consumes code, then the challenge, and only then creates
// the session. Errors: domain.ErrChallengeExpired, domain.ErrAccountInactive and those of
// useSecondFactor.
func (s *AuthService) VerifyChallenge(ctx context.Context, token, code string) (VerifiedLogin, error) {
	a, c, err := s.lockChallenge(ctx, token, domain.ChallengeVerify)
	if err != nil {
		return VerifiedLogin{}, err
	}
	defer a.unlock()
	clear(c.DEK) // the session gets the one of Take
	recovery, left, err := s.useSecondFactor(ctx, a.factor, code)
	if errors.Is(err, domain.ErrInvalidCode) {
		s.Challenges.Fail(token)
	}
	if err != nil {
		return VerifiedLogin{}, err
	}
	taken, err := s.Challenges.Take(token, domain.ChallengeVerify)
	if err != nil {
		return VerifiedLogin{}, fmt.Errorf("consume challenge: %w", err)
	}
	res, err := s.newSession(a.user, taken.DEK, recovery)
	if err != nil {
		clear(taken.DEK)
		return VerifiedLogin{}, err
	}
	return VerifiedLogin{LoginResult: res, RecoveryCodeUsed: recovery, RecoveryCodesLeft: left}, nil
}

// StartEnrollment creates a pending authenticator for a signed-in user after checking password
// and, when a factor is active (it will be replaced), code. The code may be omitted shortly
// after the session used a recovery code. Errors: domain.ErrEnrollmentClosed, those of
// verifySessionPassword and useSecondFactor.
func (s *AuthService) StartEnrollment(ctx context.Context, sess domain.Session, token, password, code string) (MFASetup, error) {
	if !s.enrollmentOpen() {
		return MFASetup{}, domain.ErrEnrollmentClosed
	}
	u, err := s.verifySessionPassword(ctx, sess, password)
	if err != nil {
		return MFASetup{}, err
	}
	a, err := s.lockSession(ctx, u, token)
	if err != nil {
		return MFASetup{}, err
	}
	defer a.unlock()
	if code != "" || !s.within(sess.RecoveryAt, recoveryGrace) {
		if _, err := s.checkSecondFactor(ctx, a, code); err != nil {
			return MFASetup{}, err
		}
	}
	return s.newEnrollment(a, time.Time{})
}

// StartRequiredEnrollment creates a pending authenticator for the enrollment challenge of a
// login or registration. Errors: domain.ErrEnrollmentClosed, domain.ErrChallengeExpired.
func (s *AuthService) StartRequiredEnrollment(ctx context.Context, challenge string) (MFASetup, error) {
	if !s.enrollmentOpen() {
		return MFASetup{}, domain.ErrEnrollmentClosed
	}
	a, c, err := s.lockChallenge(ctx, challenge, domain.ChallengeEnroll)
	if err != nil {
		return MFASetup{}, err
	}
	defer a.unlock()
	clear(c.DEK)
	return s.newEnrollment(a, c.ExpiresAt)
}

// newEnrollment stores a new secret for a, discarding a previous pending one. It lasts
// enrollmentTTL, but never beyond limit (when set). The caller holds the account lock.
func (s *AuthService) newEnrollment(a account, limit time.Time) (MFASetup, error) {
	secret, err := s.TOTP.NewSecret()
	if err != nil {
		return MFASetup{}, fmt.Errorf("create second factor secret: %w", err)
	}
	now := clockNow(s.Clock)
	expires := now.Add(enrollmentTTL)
	if !limit.IsZero() && limit.Before(expires) {
		expires = limit
	}
	setup := MFASetup{
		ID:        domain.NewID(),
		Secret:    s.TOTP.Encode(secret),
		URI:       s.TOTP.URI(secret, a.user.Nickname),
		Account:   a.user.Nickname,
		ExpiresIn: expires.Sub(now),
	}
	err = s.Enrollments.Put(domain.MFAEnrollment{
		ID: setup.ID, UserID: a.user.ID, Secret: secret, Replaces: a.factor.ID, ExpiresAt: expires,
	})
	if err != nil {
		clear(secret)
		return MFASetup{}, fmt.Errorf("store enrollment: %w", storeError(err))
	}
	return setup, nil
}

// ConfirmEnrollment activates the pending authenticator id of a signed-in user with its first
// code. Every earlier session, including this one, is revoked and a new one is returned.
func (s *AuthService) ConfirmEnrollment(ctx context.Context, sess domain.Session, token, id, code string) (ActivatedMFA, error) {
	a, err := s.lockAccount(ctx, sess.UserID, s.sessionAlive(token))
	if err != nil {
		return ActivatedMFA{}, err
	}
	defer a.unlock()
	return s.activate(ctx, a, id, code, bytes.Clone(sess.DEK))
}

// ConfirmRequiredEnrollment is ConfirmEnrollment for an enrollment challenge.
func (s *AuthService) ConfirmRequiredEnrollment(ctx context.Context, challenge, id, code string) (ActivatedMFA, error) {
	a, c, err := s.lockChallenge(ctx, challenge, domain.ChallengeEnroll)
	if err != nil {
		return ActivatedMFA{}, err
	}
	defer a.unlock()
	res, err := s.activate(ctx, a, id, code, c.DEK)
	if errors.Is(err, domain.ErrInvalidCode) {
		s.Challenges.Fail(challenge)
	}
	return res, err
}

// activate stores the pending factor id, revokes everything the account had open and creates
// its new session. Until the factor is stored nothing changes, so a failure keeps the previous
// factor and the pending one can be confirmed again. It takes ownership of dek. The caller
// holds the account lock. Errors: domain.ErrEnrollmentClosed, domain.ErrChallengeExpired,
// domain.ErrMFAAlreadyEnabled, domain.ErrInvalidCode, domain.ErrMFAUnavailable,
// *domain.RetryAfterError.
func (s *AuthService) activate(ctx context.Context, a account, id, code string, dek []byte) (_ ActivatedMFA, err error) {
	defer func() {
		if err != nil {
			clear(dek)
		}
	}()
	if !s.enrollmentOpen() {
		return ActivatedMFA{}, domain.ErrEnrollmentClosed
	}
	userID, now := a.user.ID, clockNow(s.Clock)
	e, err := s.Enrollments.Get(userID, id)
	if err != nil {
		return ActivatedMFA{}, fmt.Errorf("resolve enrollment: %w", err)
	}
	defer clear(e.Secret)
	if e.Replaces != a.factor.ID {
		return ActivatedMFA{}, domain.ErrMFAAlreadyEnabled
	}
	if wait := s.factorLockedFor(userID, now); wait > 0 {
		return ActivatedMFA{}, &domain.RetryAfterError{After: wait}
	}
	// A recovery code leaves digits empty, which never matches.
	digits, _, _ := domain.ParseSecondFactor(code)
	step, ok := int64(0), false
	if digits != "" {
		step, ok = s.TOTP.Match(e.Secret, digits, now)
	}
	if !ok {
		s.recordFactorFailure(userID, now)
		s.Enrollments.Fail(userID, id)
		return ActivatedMFA{}, domain.ErrInvalidCode
	}

	f := domain.MFAFactor{ID: domain.NewID(), UserID: userID, ConfirmedAt: now, LastStep: step}
	if f.SealedSecret, f.KeyVersion, err = s.Sealer.Seal(userID, f.ID, e.Secret); err != nil {
		return ActivatedMFA{}, fmt.Errorf("seal second factor: %w", err)
	}
	codes, hashes := newRecoveryCodes()
	if err := s.MFA.Activate(ctx, f, e.Replaces, hashes); err != nil {
		return ActivatedMFA{}, fmt.Errorf("store second factor: %w", err)
	}
	s.resetFactorFailures(userID)
	s.revoke(userID, "")
	res, err := s.newSession(a.user, dek, false)
	if err != nil {
		return ActivatedMFA{}, err
	}
	return ActivatedMFA{LoginResult: res, RecoveryCodes: codes}, nil
}

func newRecoveryCodes() (codes []string, hashes [][]byte) {
	for range domain.RecoveryCodesPerBatch {
		code, hash := domain.NewMFARecoveryCode()
		codes, hashes = append(codes, code), append(hashes, hash)
	}
	return codes, hashes
}

// Reauthenticate verifies the password and, when there is one, the factor of the session again
// and returns until when that authorises destructive administration.
func (s *AuthService) Reauthenticate(ctx context.Context, sess domain.Session, token, password, code string) (time.Time, error) {
	u, err := s.verifySessionPassword(ctx, sess, password)
	if err != nil {
		return time.Time{}, err
	}
	a, err := s.lockSession(ctx, u, token)
	if err != nil {
		return time.Time{}, err
	}
	defer a.unlock()
	recovery, err := s.checkSecondFactor(ctx, a, code)
	if err != nil {
		return time.Time{}, err
	}
	now := clockNow(s.Clock)
	s.Sessions.SetReauth(token, now, recovery)
	return now.Add(reauthWindow), nil
}

// RegenerateRecoveryCodes replaces every recovery code of the account's factor.
// Errors: domain.ErrMFANotEnabled and those of Reauthenticate.
func (s *AuthService) RegenerateRecoveryCodes(ctx context.Context, sess domain.Session, token, password, code string) ([]string, error) {
	u, err := s.verifySessionPassword(ctx, sess, password)
	if err != nil {
		return nil, err
	}
	a, err := s.lockSession(ctx, u, token)
	if err != nil {
		return nil, err
	}
	defer a.unlock()
	if a.step != LoginMFARequired {
		return nil, domain.ErrMFANotEnabled
	}
	if _, err := s.checkSecondFactor(ctx, a, code); err != nil {
		return nil, err
	}
	codes, hashes := newRecoveryCodes()
	if err := s.MFA.ReplaceRecoveryCodes(ctx, u.ID, a.factor.ID, hashes); err != nil {
		return nil, fmt.Errorf("store recovery codes: %w", err)
	}
	return codes, nil
}

// DisableMFA removes the factor of an account whose policy allows it, keeps the current session,
// revokes everything else and schedules the reminder. Errors: domain.ErrMFANotEnabled,
// domain.ErrMFARequiredByPolicy and those of Reauthenticate.
func (s *AuthService) DisableMFA(ctx context.Context, sess domain.Session, token, password, code string) error {
	u, err := s.verifySessionPassword(ctx, sess, password)
	if err != nil {
		return err
	}
	a, err := s.lockSession(ctx, u, token)
	if err != nil {
		return err
	}
	defer a.unlock()
	if a.step != LoginMFARequired {
		return domain.ErrMFANotEnabled
	}
	if s.mfaRequired(a.user) {
		return domain.ErrMFARequiredByPolicy
	}
	if _, err := s.checkSecondFactor(ctx, a, code); err != nil {
		return err
	}
	if err := s.MFA.Disable(ctx, u.ID, a.factor.ID, clockNow(s.Clock).Add(mfaReminderDelay)); err != nil {
		return fmt.Errorf("disable second factor: %w", err)
	}
	s.revoke(u.ID, token)
	return nil
}

// SnoozeMFAReminder postpones the reminder and returns until when.
func (s *AuthService) SnoozeMFAReminder(ctx context.Context, sess domain.Session) (time.Time, error) {
	if s.MFA == nil {
		return time.Time{}, domain.ErrEnrollmentClosed
	}
	at := clockNow(s.Clock).Add(mfaReminderDelay)
	if err := s.MFA.SetRemindAfter(ctx, sess.UserID, at); err != nil {
		return time.Time{}, fmt.Errorf("postpone reminder: %w", err)
	}
	return at, nil
}

// MFAState describes the second factor of u.
func (s *AuthService) MFAState(ctx context.Context, u domain.User) (MFAState, error) {
	step, f, err := s.loginStep(ctx, u)
	if err != nil {
		return MFAState{}, err
	}
	st := MFAState{Available: s.enrollmentOpen(), Required: s.mfaRequired(u)}
	if step == LoginMFARequired {
		st.Enabled, st.CanDisable, st.ConfirmedAt = true, !st.Required, f.ConfirmedAt
		if st.RecoveryCodesLeft, err = s.MFA.RecoveryCodesLeft(ctx, u.ID); err != nil {
			return MFAState{}, fmt.Errorf("count recovery codes: %w", err)
		}
		return st, nil
	}
	st.ReminderDue = step == LoginAuthenticated && st.Available && s.Config.MFAReminders &&
		!clockNow(s.Clock).Before(u.MFARemindAfter)
	return st, nil
}

// AuthorizeAdmin implements AdminAuthorizer.
func (s *AuthService) AuthorizeAdmin(ctx context.Context, sess domain.Session) error {
	u, err := s.Users.GetByID(ctx, sess.UserID)
	if errors.Is(err, domain.ErrNotFound) {
		return domain.ErrUnauthorized
	}
	if err != nil {
		return fmt.Errorf("look up user: %w", err)
	}
	step, _, err := s.loginStep(ctx, u)
	switch {
	case errors.Is(err, domain.ErrAccountInactive):
		return domain.ErrUnauthorized
	case err != nil:
		return err
	case u.Role != domain.RoleAdmin:
		return domain.ErrForbidden
	case step == LoginEnrollmentRequired:
		return domain.ErrMFAEnrollmentRequired
	}
	return nil
}

// RequireRecentAuth implements AdminAuthorizer.
func (s *AuthService) RequireRecentAuth(sess domain.Session) error {
	if !s.within(sess.ReauthAt, reauthWindow) {
		return domain.ErrReauthRequired
	}
	return nil
}

// within reports whether at is set and at most window ago.
func (s *AuthService) within(at time.Time, window time.Duration) bool {
	return !at.IsZero() && clockNow(s.Clock).Sub(at) <= window
}

// ResealFactors encrypts with the current key the factors sealed with an older one and returns
// how many it changed. Run it at start-up, before serving. A factor that cannot be opened is
// left as it is and reported in the error, as are existing factors when there is no key at
// all (domain.ErrMFAUnavailable): their owners cannot sign in until the key is back. When the
// current key does not open a factor sealed with its own version, the key was changed without
// a new version: enrollment closes, so that one version never mixes factors of two keys.
func (s *AuthService) ResealFactors(ctx context.Context) (int, error) {
	if s.MFA == nil {
		return 0, nil
	}
	current := 0 // versions start at 1: without a key every factor is listed
	if s.Sealer.Available() {
		current = s.Sealer.CurrentVersion()
	}
	factors, err := s.MFA.FactorsWithOldKey(ctx, 0) // every factor
	if err != nil {
		return 0, fmt.Errorf("list second factors: %w", err)
	}
	if current == 0 {
		if len(factors) > 0 {
			return 0, fmt.Errorf("%d accounts have a second factor and no key is configured: %w", len(factors), domain.ErrMFAUnavailable)
		}
		return 0, nil
	}
	// Every factor of the current version first: nothing may be sealed with a replaced key.
	for _, f := range factors {
		if f.KeyVersion != current {
			continue
		}
		secret, err := s.openFactor(f)
		clear(secret)
		if err != nil {
			s.Config.MFAEnrollment = false
			return 0, fmt.Errorf("the key of version %d was replaced, enrollment closed: %w", current, err)
		}
	}
	done, errs := 0, []error(nil)
	for _, f := range factors {
		if f.KeyVersion == current {
			continue
		}
		if err := s.reseal(ctx, f); err != nil {
			errs = append(errs, fmt.Errorf("factor %s, key version %d: %w", f.ID, f.KeyVersion, err))
			continue
		}
		done++
	}
	return done, errors.Join(errs...)
}

func (s *AuthService) reseal(ctx context.Context, f domain.MFAFactor) error {
	secret, err := s.openFactor(f)
	if err != nil {
		return err
	}
	defer clear(secret)
	sealed, version, err := s.Sealer.Seal(f.UserID, f.ID, secret)
	if err != nil {
		return fmt.Errorf("seal second factor: %w", err)
	}
	if err := s.MFA.Reseal(ctx, f, sealed, version); err != nil {
		return fmt.Errorf("store second factor: %w", err)
	}
	return nil
}
