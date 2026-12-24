package app

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math"
	"strings"
	"sync"
	"time"

	"github.com/KauaMelchioretto/filebox-backend/internal/domain"
)

// maxTrackedNicknames bounds the login-failure table: when it is full, entries that are
// not locked and have been idle for longer than the lock-out window are pruned first.
const maxTrackedNicknames = 10000

// dummyPassword is hashed once so that a login for an unknown nickname verifies a
// password against a real hash, spending the same work as a wrong password.
const dummyPassword = "filebox: no such user, dummy password"

// dummyUserID binds the dummy wrapped key used by spendDummyUnwrap.
const dummyUserID = "filebox:dummy-user"

// AuthService registers users, logs them in and resolves tokens to sessions.
// It keeps per-nickname failure counters in memory, so it must be used through a
// pointer and not copied after first use.
type AuthService struct {
	Users    UserRepository
	Hasher   PasswordHasher
	Keys     KeyManager
	Sessions SessionStore
	Clock    Clock
	Config   AuthConfig

	// The second factor. With MFA nil the service only checks passwords; otherwise every field
	// down to Revoker is required. Locks and Revoker are shared with whatever else changes
	// the state of an account.
	MFA         MFARepository
	Sealer      MFASealer
	TOTP        TOTP
	Challenges  ChallengeStore
	Enrollments EnrollmentStore
	Locks       *AccountLocks
	Revoker     *Revoker
	ownLocks    AccountLocks // used when Locks is nil

	mu             sync.Mutex
	failures       map[string]*loginFailures // keyed by lower-cased nickname
	factorFailures map[string]*loginFailures // keyed by user id

	dummyOnce sync.Once
	dummyHash string
	dummyErr  error

	dummyWrapOnce sync.Once
	dummyWrapped  []byte
	dummyWrapErr  error
}

// loginFailures is the consecutive-failure record of one nickname or second factor.
type loginFailures struct {
	count       int
	last        time.Time
	lockedUntil time.Time
}

// Register validates the credentials, hashes the password, creates and wraps a new DEK and
// stores the user with role user. In RegistrationInvite mode (the default) inviteCode must be
// a valid, unused, unrevoked and unexpired invite, consumed atomically with the insert; in
// RegistrationOpen mode inviteCode is ignored.
// Errors: domain.ErrInvalidInput, domain.ErrInvalidInvite, domain.ErrNicknameTaken, and
// domain.ErrEnrollmentClosed, before the invite is used, when the account would need a second
// factor that cannot be configured now.
//
// The DEK is also wrapped with a new recovery key, returned once in Registration.RecoveryKey
// and never stored. An account that must enroll gets a challenge instead of having to log in;
// an abandoned enrollment resumes with a login, without another invite.
func (s *AuthService) Register(ctx context.Context, nickname, password, inviteCode string) (Registration, error) {
	if err := domain.ValidateCredentials(nickname, password); err != nil {
		return Registration{}, err
	}
	var codeHash []byte
	invite := s.Config.Registration != RegistrationOpen
	if invite {
		h, err := domain.ParseInviteCode(inviteCode)
		if err != nil {
			return Registration{}, err
		}
		codeHash = h
	}
	mustEnroll := false
	if s.MFA != nil {
		_, cutoff, err := s.MFA.SignupCutoff(ctx)
		if err != nil {
			return Registration{}, fmt.Errorf("read signup policy: %w", err)
		}
		if cutoff && !s.enrollmentOpen() {
			return Registration{}, domain.ErrEnrollmentClosed
		}
		mustEnroll = cutoff
	}
	u, recoveryKey, dek, err := s.newUser(ctx, nickname, password, domain.RoleUser, true)
	if err != nil {
		return Registration{}, err
	}
	defer clear(dek)
	u.MFARequiredAtSignup = mustEnroll
	if invite {
		err = s.Users.CreateWithInvite(ctx, u, codeHash, u.CreatedAt)
	} else {
		err = s.Users.Create(ctx, u)
	}
	if err != nil {
		return Registration{}, fmt.Errorf("create user: %w", err)
	}
	reg := Registration{User: u, RecoveryKey: recoveryKey, EnrollmentRequired: mustEnroll}
	if s.MFA != nil {
		s.challengeNewUser(ctx, &reg, dek)
	}
	return reg, nil
}

// challengeNewUser adds the enrollment challenge to reg when the stored account needs one. The
// account exists and its recovery key can never be shown again, so a failure here only leaves
// the challenge out: the user logs in to get one.
func (s *AuthService) challengeNewUser(ctx context.Context, reg *Registration, dek []byte) {
	a, err := s.lockAccount(ctx, reg.ID, nil)
	if err != nil {
		return
	}
	defer a.unlock()
	// The stored account decides: the cutoff may have started after it was read above.
	reg.EnrollmentRequired = a.step == LoginEnrollmentRequired
	if !reg.EnrollmentRequired || !s.enrollmentOpen() {
		return
	}
	own := bytes.Clone(dek)
	if reg.Challenge, err = s.newChallenge(a, own); err != nil {
		clear(own)
	}
}

// Recover sets a new password for nickname with its recovery key: it unwraps the DEK with
// the key, wraps it with newPassword and with a new recovery key (returned once), stores
// all three atomically and revokes every session of the user. Documents are not touched.
// A wrong nickname or key and a user without a recovery key return
// domain.ErrInvalidCredentials after comparable work and count as a failure in the
// per-nickname lock-out (*domain.RetryAfterError). Invalid nickname or new password:
// domain.ErrInvalidInput. The second factor, its policy and the account state stay as they
// are: an inactive account gets its new password but remains inactive, and one being deleted
// behaves as an unknown nickname.
func (s *AuthService) Recover(ctx context.Context, nickname, recoveryKey, newPassword string) (string, error) {
	if err := domain.ValidateCredentials(nickname, newPassword); err != nil {
		return "", err
	}
	key := strings.ToLower(nickname)
	if wait := s.lockedFor(key, clockNow(s.Clock)); wait > 0 {
		return "", &domain.RetryAfterError{After: wait}
	}
	canonical, err := domain.ParseRecoveryKey(recoveryKey)
	if err != nil {
		s.recordFailure(key, clockNow(s.Clock))
		return "", domain.ErrInvalidCredentials
	}
	u, err := s.Users.GetByNickname(ctx, nickname)
	if err != nil && !errors.Is(err, domain.ErrNotFound) {
		return "", fmt.Errorf("look up user: %w", err)
	}
	if err != nil || u.RecoveryWrappedKey == nil || u.Status == domain.UserDeleting {
		if err := s.spendDummyUnwrap(canonical); err != nil {
			return "", err
		}
		s.recordFailure(key, clockNow(s.Clock))
		return "", domain.ErrInvalidCredentials
	}
	dek, err := s.Keys.Unwrap(canonical, u.ID, u.RecoveryWrappedKey)
	if errors.Is(err, domain.ErrInvalidCredentials) {
		s.recordFailure(key, clockNow(s.Clock))
		return "", domain.ErrInvalidCredentials
	}
	if err != nil {
		return "", fmt.Errorf("unwrap data key: %w", err)
	}
	defer clear(dek)

	hash, err := s.Hasher.Hash(newPassword)
	if err != nil {
		return "", fmt.Errorf("hash password: %w", err)
	}
	wrapped, err := s.Keys.Wrap(newPassword, u.ID, dek)
	if err != nil {
		return "", fmt.Errorf("wrap data key: %w", err)
	}
	next, recWrapped, err := s.newRecovery(u.ID, dek)
	if err != nil {
		return "", err
	}
	to := domain.Credentials{PasswordHash: hash, WrappedKey: wrapped, RecoveryWrappedKey: recWrapped}
	defer s.lock(u.ID)()
	cur, err := s.Users.GetByID(ctx, u.ID)
	if errors.Is(err, domain.ErrNotFound) || err == nil && cur.Status == domain.UserDeleting {
		return "", domain.ErrInvalidCredentials
	}
	if err != nil {
		return "", fmt.Errorf("look up user: %w", err)
	}
	if err := s.Users.UpdateCredentials(ctx, u.ID, u.Credentials(), to); err != nil {
		return "", fmt.Errorf("store credentials: %w", err)
	}
	s.resetFailures(key)
	s.revoke(u.ID, "")
	return next, nil
}

// ChangePassword verifies current, re-hashes newPassword and re-wraps the session's DEK with
// it in one update, then revokes every other session of the user (token stays valid) and the
// pending challenges and tickets. An account with a second factor also needs code.
// Errors: domain.ErrInvalidInput (new password), domain.ErrInvalidCredentials (wrong current
// password, counted in the lock-out), *domain.RetryAfterError and those of useSecondFactor.
func (s *AuthService) ChangePassword(ctx context.Context, sess domain.Session, token, current, newPassword, code string) error {
	if err := domain.ValidatePassword(newPassword); err != nil {
		return err
	}
	u, err := s.verifySessionPassword(ctx, sess, current)
	if err != nil {
		return err
	}
	hash, err := s.Hasher.Hash(newPassword)
	if err != nil {
		return fmt.Errorf("hash password: %w", err)
	}
	wrapped, err := s.Keys.Wrap(newPassword, u.ID, sess.DEK)
	if err != nil {
		return fmt.Errorf("wrap data key: %w", err)
	}
	a, err := s.lockSession(ctx, u, token)
	if err != nil {
		return err
	}
	defer a.unlock()
	if _, err := s.checkSecondFactor(ctx, a, code); err != nil {
		return err
	}
	from := a.user.Credentials()
	to := domain.Credentials{PasswordHash: hash, WrappedKey: wrapped, RecoveryWrappedKey: from.RecoveryWrappedKey}
	if err := s.Users.UpdateCredentials(ctx, u.ID, from, to); err != nil {
		return fmt.Errorf("store credentials: %w", err)
	}
	s.revoke(u.ID, token)
	return nil
}

// RegenerateRecoveryKey verifies password, and code when there is a second factor, and replaces
// the user's recovery key with a new one wrapping the session's DEK; the previous key stops
// working. Sessions stay valid; pending challenges and tickets do not. Errors: as
// ChangePassword.
func (s *AuthService) RegenerateRecoveryKey(ctx context.Context, sess domain.Session, token, password, code string) (string, error) {
	u, err := s.verifySessionPassword(ctx, sess, password)
	if err != nil {
		return "", err
	}
	next, recWrapped, err := s.newRecovery(u.ID, sess.DEK)
	if err != nil {
		return "", err
	}
	a, err := s.lockSession(ctx, u, token)
	if err != nil {
		return "", err
	}
	defer a.unlock()
	if _, err := s.checkSecondFactor(ctx, a, code); err != nil {
		return "", err
	}
	from := a.user.Credentials()
	to := from
	to.RecoveryWrappedKey = recWrapped
	if err := s.Users.UpdateCredentials(ctx, u.ID, from, to); err != nil {
		return "", fmt.Errorf("store recovery key: %w", err)
	}
	s.revokePending(u.ID)
	return next, nil
}

// verifySessionPassword loads the session's user and checks password against it, honouring
// and feeding the per-nickname lock-out.
func (s *AuthService) verifySessionPassword(ctx context.Context, sess domain.Session, password string) (domain.User, error) {
	if len(sess.DEK) == 0 {
		return domain.User{}, domain.ErrUnauthorized
	}
	u, err := s.Users.GetByID(ctx, sess.UserID)
	if errors.Is(err, domain.ErrNotFound) {
		return domain.User{}, domain.ErrUnauthorized
	}
	if err != nil {
		return domain.User{}, fmt.Errorf("look up user: %w", err)
	}
	if u.Status.OrActive() != domain.UserActive {
		return domain.User{}, domain.ErrUnauthorized
	}
	key := strings.ToLower(u.Nickname)
	if wait := s.lockedFor(key, clockNow(s.Clock)); wait > 0 {
		return domain.User{}, &domain.RetryAfterError{After: wait}
	}
	ok, err := s.Hasher.Verify(password, u.PasswordHash)
	if err != nil {
		return domain.User{}, fmt.Errorf("verify password: %w", err)
	}
	if !ok {
		s.recordFailure(key, clockNow(s.Clock))
		return domain.User{}, domain.ErrInvalidCredentials
	}
	s.resetFailures(key)
	return u, nil
}

// newRecovery returns a new recovery key and dek wrapped with it for userID.
func (s *AuthService) newRecovery(userID string, dek []byte) (string, []byte, error) {
	key := domain.NewRecoveryKey()
	wrapped, err := s.Keys.Wrap(key, userID, dek)
	if err != nil {
		return "", nil, fmt.Errorf("wrap data key with recovery key: %w", err)
	}
	return key, wrapped, nil
}

// spendDummyUnwrap unwraps a dummy wrapped key with key, so that recovering an unknown
// nickname (or one without a recovery key) costs as much as a wrong recovery key.
func (s *AuthService) spendDummyUnwrap(key string) error {
	s.dummyWrapOnce.Do(func() {
		dek, err := s.Keys.NewDataKey()
		if err != nil {
			s.dummyWrapErr = err
			return
		}
		defer clear(dek)
		s.dummyWrapped, s.dummyWrapErr = s.Keys.Wrap(domain.NewRecoveryKey(), dummyUserID, dek)
	})
	if s.dummyWrapErr != nil {
		return fmt.Errorf("wrap dummy key: %w", s.dummyWrapErr)
	}
	if dek, err := s.Keys.Unwrap(key, dummyUserID, s.dummyWrapped); err == nil {
		clear(dek)
	}
	return nil
}

// EnsureAdmin makes sure nickname exists with role admin. A missing user is created with
// password; an existing user is promoted and keeps its password (password is then unused).
// It is idempotent and never logs or returns the password. An account that is not active is
// left untouched: domain.ErrAccountInactive, or domain.ErrAccountDeleting while its removal
// runs, which the caller reports without refusing to start.
func (s *AuthService) EnsureAdmin(ctx context.Context, nickname, password string) error {
	if err := domain.ValidateCredentials(nickname, password); err != nil {
		return err
	}
	existing, err := s.Users.GetByNickname(ctx, nickname)
	switch {
	case err == nil:
		switch {
		case existing.Status == domain.UserDeleting:
			return domain.ErrAccountDeleting
		case existing.Status.OrActive() != domain.UserActive:
			return domain.ErrAccountInactive
		case existing.Role == domain.RoleAdmin:
			return nil
		}
		defer s.lock(existing.ID)()
		if err := s.Users.SetRole(ctx, existing.ID, domain.RoleAdmin); err != nil {
			return fmt.Errorf("promote admin: %w", err)
		}
		s.revoke(existing.ID, "") // the policy for administrators applies from the next login
		return nil
	case !errors.Is(err, domain.ErrNotFound):
		return fmt.Errorf("look up admin: %w", err)
	}
	// The bootstrap admin gets no recovery key (nobody could see it); it can create one
	// with POST /v1/me/recovery-key.
	u, _, dek, err := s.newUser(ctx, nickname, password, domain.RoleAdmin, false)
	if err != nil {
		return err
	}
	clear(dek)
	if err := s.Users.Create(ctx, u); err != nil {
		return fmt.Errorf("create admin: %w", err)
	}
	return nil
}

// newUser hashes the password and creates and wraps a new DEK, also with a new recovery key
// (returned) when withRecovery is set; it does not store the user. The caller wipes the DEK.
func (s *AuthService) newUser(ctx context.Context, nickname, password string, role domain.Role, withRecovery bool) (_ domain.User, recoveryKey string, dek []byte, err error) {
	if err := ctx.Err(); err != nil {
		return domain.User{}, "", nil, err
	}
	hash, err := s.Hasher.Hash(password)
	if err != nil {
		return domain.User{}, "", nil, fmt.Errorf("hash password: %w", err)
	}
	key, err := s.Keys.NewDataKey()
	if err != nil {
		return domain.User{}, "", nil, fmt.Errorf("create data key: %w", err)
	}
	defer func() {
		if err != nil {
			clear(key)
		}
	}()
	u := domain.User{
		ID:           domain.NewID(),
		Nickname:     nickname,
		PasswordHash: hash,
		CreatedAt:    clockNow(s.Clock),
		Role:         role,
	}
	if u.WrappedKey, err = s.Keys.Wrap(password, u.ID, key); err != nil {
		return domain.User{}, "", nil, fmt.Errorf("wrap data key: %w", err)
	}
	if withRecovery {
		if recoveryKey, u.RecoveryWrappedKey, err = s.newRecovery(u.ID, key); err != nil {
			return domain.User{}, "", nil, err
		}
	}
	return u, recoveryKey, key, nil
}

// Login verifies the password, unwraps the DEK and creates a session, or the challenge for what
// is still missing (see LoginResult). Unknown nickname and wrong password both return
// domain.ErrInvalidCredentials, after doing comparable work. Only a valid password reveals
// domain.ErrAccountInactive, domain.ErrMFAUnavailable or domain.ErrEnrollmentClosed.
// After Config.MaxFailures consecutive failures for a nickname it returns *domain.RetryAfterError
// until the lock-out passes; a success resets the counter. Credentials that cannot be valid
// return domain.ErrInvalidInput without counting as a failure.
func (s *AuthService) Login(ctx context.Context, nickname, password string) (LoginResult, error) {
	if err := domain.ValidateCredentials(nickname, password); err != nil {
		return LoginResult{}, err
	}
	key := strings.ToLower(nickname)
	if wait := s.lockedFor(key, clockNow(s.Clock)); wait > 0 {
		return LoginResult{}, &domain.RetryAfterError{After: wait}
	}

	u, err := s.Users.GetByNickname(ctx, nickname)
	if errors.Is(err, domain.ErrNotFound) || err == nil && u.Status == domain.UserDeleting {
		// The credentials of an account being deleted are gone; there is nothing to verify.
		if err := s.spendDummyWork(password); err != nil {
			return LoginResult{}, err
		}
		s.recordFailure(key, clockNow(s.Clock))
		return LoginResult{}, domain.ErrInvalidCredentials
	}
	if err != nil {
		return LoginResult{}, fmt.Errorf("look up user: %w", err)
	}
	ok, err := s.Hasher.Verify(password, u.PasswordHash)
	if err != nil {
		return LoginResult{}, fmt.Errorf("verify password: %w", err)
	}
	if !ok {
		s.recordFailure(key, clockNow(s.Clock))
		return LoginResult{}, domain.ErrInvalidCredentials
	}
	s.resetFailures(key)
	if u.Status.OrActive() != domain.UserActive {
		return LoginResult{}, domain.ErrAccountInactive
	}
	dek, err := s.Keys.Unwrap(password, u.ID, u.WrappedKey)
	if err != nil {
		return LoginResult{}, fmt.Errorf("unwrap data key: %w", err)
	}
	return s.finishLogin(ctx, u, dek)
}

// finishLogin answers a password that was valid for u. Verifying it took long enough for the
// account to change, so everything is decided again under its lock. It takes ownership of dek.
func (s *AuthService) finishLogin(ctx context.Context, u domain.User, dek []byte) (_ LoginResult, err error) {
	defer func() {
		if err != nil {
			clear(dek)
		}
	}()
	a, err := s.lockAccount(ctx, u.ID, nil)
	if err != nil {
		return LoginResult{}, err
	}
	defer a.unlock()
	if !samePassword(a.user, u) {
		return LoginResult{}, domain.ErrInvalidCredentials
	}
	switch a.step {
	case LoginMFARequired:
		// Without the server key no code can be checked: say so instead of asking for one.
		secret, err := s.openFactor(a.factor)
		if err != nil {
			return LoginResult{}, err
		}
		clear(secret)
		return s.newChallenge(a, dek)
	case LoginEnrollmentRequired:
		if !s.enrollmentOpen() {
			return LoginResult{}, domain.ErrEnrollmentClosed
		}
		return s.newChallenge(a, dek)
	}
	return s.newSession(a.user, dek, false)
}

// newSession creates a full session, authenticated just now; recovery tells that a recovery code
// was used. It takes ownership of dek on success. The caller holds the account lock.
func (s *AuthService) newSession(u domain.User, dek []byte, recovery bool) (LoginResult, error) {
	now := clockNow(s.Clock)
	sess := domain.Session{
		UserID:    u.ID,
		Nickname:  u.Nickname,
		Role:      u.Role.OrUser(),
		DEK:       dek,
		CreatedAt: now,
		ExpiresAt: now.Add(s.Config.SessionMaxAge),
		ReauthAt:  now,
	}
	if recovery {
		sess.RecoveryAt = now
	}
	token, err := s.Sessions.Create(sess)
	if err != nil {
		return LoginResult{}, fmt.Errorf("create session: %w", err)
	}
	return LoginResult{Status: LoginAuthenticated, Token: token, ExpiresAt: sess.ExpiresAt}, nil
}

// Authenticate resolves a bearer token against the current account: the session of one that is
// not active is revoked, and the role is the stored one. Errors: domain.ErrUnauthorized.
func (s *AuthService) Authenticate(ctx context.Context, token string) (domain.Session, error) {
	if token == "" {
		return domain.Session{}, domain.ErrUnauthorized
	}
	sess, err := s.Sessions.Get(token)
	if err != nil {
		return domain.Session{}, fmt.Errorf("resolve token: %w", err)
	}
	if !sess.ExpiresAt.IsZero() && !clockNow(s.Clock).Before(sess.ExpiresAt) {
		clear(sess.DEK)
		s.Sessions.Delete(token)
		return domain.Session{}, domain.ErrUnauthorized
	}
	u, err := s.Users.GetByID(ctx, sess.UserID)
	if err != nil && !errors.Is(err, domain.ErrNotFound) {
		clear(sess.DEK)
		return domain.Session{}, fmt.Errorf("look up user: %w", err)
	}
	if err != nil || u.Status.OrActive() != domain.UserActive {
		clear(sess.DEK)
		s.Sessions.Delete(token)
		return domain.Session{}, domain.ErrUnauthorized
	}
	sess.Nickname, sess.Role = u.Nickname, u.Role.OrUser()
	return sess, nil
}

// Logout revokes the token. Unknown tokens are ignored.
func (s *AuthService) Logout(ctx context.Context, token string) {
	if token != "" {
		s.Sessions.Delete(token)
	}
}

// spendDummyWork verifies password against a hash of a dummy password, so that an unknown
// nickname costs as much as a wrong password. The dummy hash is computed once.
func (s *AuthService) spendDummyWork(password string) error {
	s.dummyOnce.Do(func() {
		s.dummyHash, s.dummyErr = s.Hasher.Hash(dummyPassword)
	})
	if s.dummyErr != nil {
		return fmt.Errorf("hash dummy password: %w", s.dummyErr)
	}
	_, _ = s.Hasher.Verify(password, s.dummyHash)
	return nil
}

// lockedFor returns how long the nickname key stays locked out at now, or 0.
func (s *AuthService) lockedFor(key string, now time.Time) time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.failures[key].lockedFor(now)
}

func (s *AuthService) factorLockedFor(userID string, now time.Time) time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.factorFailures[userID].lockedFor(now)
}

func (f *loginFailures) lockedFor(now time.Time) time.Duration {
	if f == nil || !now.Before(f.lockedUntil) {
		return 0
	}
	return f.lockedUntil.Sub(now)
}

// recordFailure counts a failed login for key and starts a lock-out once the count reaches
// Config.MaxFailures: LockoutBase, doubled for every further failure, capped at LockoutMax.
func (s *AuthService) recordFailure(key string, now time.Time) {
	if s.Config.MaxFailures <= 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failures == nil {
		s.failures = make(map[string]*loginFailures)
	}
	f := countFailure(s.failures, key, now, max(s.Config.LockoutMax, s.Config.LockoutBase))
	if f.count >= s.Config.MaxFailures {
		f.lockedUntil = now.Add(s.lockout(f.count - s.Config.MaxFailures))
	}
}

// recordFactorFailure counts a wrong second factor of userID, with its own lock-out. Only
// accounts whose password was accepted get here, so the table needs no pruning, and nothing
// but an accepted factor forgets a failure.
func (s *AuthService) recordFactorFailure(userID string, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.factorFailures == nil {
		s.factorFailures = make(map[string]*loginFailures)
	}
	f := s.factorFailures[userID]
	if f == nil {
		f = &loginFailures{}
		s.factorFailures[userID] = f
	}
	f.count++
	if f.count >= factorMaxFailures {
		f.lockedUntil = now.Add(doubled(factorLockoutBase, factorLockoutMax, f.count-factorMaxFailures))
	}
}

// countFailure adds a failure of key to table, pruning it when full. The caller holds s.mu.
func countFailure(table map[string]*loginFailures, key string, now time.Time, idle time.Duration) *loginFailures {
	f := table[key]
	if f == nil {
		if len(table) >= maxTrackedNicknames {
			pruneFailures(table, now, idle)
		}
		f = &loginFailures{}
		table[key] = f
	}
	f.count++
	f.last = now
	return f
}

// resetFailures forgets key's failures after a valid password.
func (s *AuthService) resetFailures(key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.failures, key)
}

// resetFactorFailures forgets userID's failures after an accepted second factor.
func (s *AuthService) resetFactorFailures(userID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.factorFailures, userID)
}

// lockout returns LockoutBase doubled extra times, capped at LockoutMax (when > 0).
func (s *AuthService) lockout(extra int) time.Duration {
	return doubled(s.Config.LockoutBase, s.Config.LockoutMax, extra)
}

// doubled returns d doubled extra times, capped at limit (when > 0) and saturating instead of
// overflowing.
func doubled(d, limit time.Duration, extra int) time.Duration {
	if d <= 0 {
		return 0
	}
	for range extra {
		if limit > 0 && d >= limit {
			break
		}
		if d > math.MaxInt64/2 {
			d = math.MaxInt64
			break
		}
		d *= 2
	}
	if limit > 0 && d > limit {
		d = limit
	}
	return d
}

// pruneFailures drops entries that are not locked and idle for longer than idle, the longest
// lock-out. The caller holds s.mu.
func pruneFailures(table map[string]*loginFailures, now time.Time, idle time.Duration) {
	for k, f := range table {
		if !now.Before(f.lockedUntil) && now.Sub(f.last) > idle {
			delete(table, k)
		}
	}
}
