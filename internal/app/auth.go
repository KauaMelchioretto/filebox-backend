package app

import (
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

	mu       sync.Mutex
	failures map[string]*loginFailures // keyed by lower-cased nickname

	dummyOnce sync.Once
	dummyHash string
	dummyErr  error
}

// loginFailures is the consecutive-failure record of one nickname.
type loginFailures struct {
	count       int
	last        time.Time
	lockedUntil time.Time
}

// Register validates the credentials, hashes the password, creates and wraps a new DEK and
// stores the user with role user. In RegistrationInvite mode (the default) inviteCode must be
// a valid, unused, unrevoked and unexpired invite, consumed atomically with the insert; in
// RegistrationOpen mode inviteCode is ignored.
// Errors: domain.ErrInvalidInput, domain.ErrInvalidInvite, domain.ErrNicknameTaken.
func (s *AuthService) Register(ctx context.Context, nickname, password, inviteCode string) (domain.User, error) {
	if err := domain.ValidateCredentials(nickname, password); err != nil {
		return domain.User{}, err
	}
	var codeHash []byte
	invite := s.Config.Registration != RegistrationOpen
	if invite {
		h, err := domain.ParseInviteCode(inviteCode)
		if err != nil {
			return domain.User{}, err
		}
		codeHash = h
	}
	u, err := s.newUser(ctx, nickname, password, domain.RoleUser)
	if err != nil {
		return domain.User{}, err
	}
	if invite {
		err = s.Users.CreateWithInvite(ctx, u, codeHash, u.CreatedAt)
	} else {
		err = s.Users.Create(ctx, u)
	}
	if err != nil {
		return domain.User{}, fmt.Errorf("create user: %w", err)
	}
	return u, nil
}

// EnsureAdmin makes sure nickname exists with role admin. A missing user is created with
// password; an existing user is promoted and keeps its password (password is then unused).
// It is idempotent and never logs or returns the password.
func (s *AuthService) EnsureAdmin(ctx context.Context, nickname, password string) error {
	if err := domain.ValidateCredentials(nickname, password); err != nil {
		return err
	}
	existing, err := s.Users.GetByNickname(ctx, nickname)
	switch {
	case err == nil:
		if existing.Role == domain.RoleAdmin {
			return nil
		}
		if err := s.Users.SetRole(ctx, existing.ID, domain.RoleAdmin); err != nil {
			return fmt.Errorf("promote admin: %w", err)
		}
		return nil
	case !errors.Is(err, domain.ErrNotFound):
		return fmt.Errorf("look up admin: %w", err)
	}
	u, err := s.newUser(ctx, nickname, password, domain.RoleAdmin)
	if err != nil {
		return err
	}
	if err := s.Users.Create(ctx, u); err != nil {
		return fmt.Errorf("create admin: %w", err)
	}
	return nil
}

// newUser hashes the password and creates and wraps a new DEK; it does not store the user.
func (s *AuthService) newUser(ctx context.Context, nickname, password string, role domain.Role) (domain.User, error) {
	if err := ctx.Err(); err != nil {
		return domain.User{}, err
	}
	hash, err := s.Hasher.Hash(password)
	if err != nil {
		return domain.User{}, fmt.Errorf("hash password: %w", err)
	}
	dek, err := s.Keys.NewDataKey()
	if err != nil {
		return domain.User{}, fmt.Errorf("create data key: %w", err)
	}
	defer clear(dek)
	u := domain.User{
		ID:           domain.NewID(),
		Nickname:     nickname,
		PasswordHash: hash,
		CreatedAt:    clockNow(s.Clock),
		Role:         role,
	}
	if u.WrappedKey, err = s.Keys.Wrap(password, u.ID, dek); err != nil {
		return domain.User{}, fmt.Errorf("wrap data key: %w", err)
	}
	return u, nil
}

// Login verifies the password, unwraps the DEK and creates a session. Unknown nickname and
// wrong password both return domain.ErrInvalidCredentials, after doing comparable work.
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
	if errors.Is(err, domain.ErrNotFound) {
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
	dek, err := s.Keys.Unwrap(password, u.ID, u.WrappedKey)
	if err != nil {
		return LoginResult{}, fmt.Errorf("unwrap data key: %w", err)
	}
	s.resetFailures(key)

	created := clockNow(s.Clock)
	sess := domain.Session{
		UserID:    u.ID,
		Nickname:  u.Nickname,
		Role:      u.Role.OrUser(),
		DEK:       dek,
		CreatedAt: created,
		ExpiresAt: created.Add(s.Config.SessionMaxAge),
	}
	token, err := s.Sessions.Create(sess)
	if err != nil {
		return LoginResult{}, fmt.Errorf("create session: %w", err)
	}
	return LoginResult{Token: token, ExpiresAt: sess.ExpiresAt}, nil
}

// Authenticate resolves a bearer token. Errors: domain.ErrUnauthorized.
func (s *AuthService) Authenticate(ctx context.Context, token string) (domain.Session, error) {
	if token == "" {
		return domain.Session{}, domain.ErrUnauthorized
	}
	sess, err := s.Sessions.Get(token)
	if err != nil {
		return domain.Session{}, fmt.Errorf("resolve token: %w", err)
	}
	if !sess.ExpiresAt.IsZero() && !clockNow(s.Clock).Before(sess.ExpiresAt) {
		s.Sessions.Delete(token)
		return domain.Session{}, domain.ErrUnauthorized
	}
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

// lockedFor returns how long key stays locked out at now, or 0.
func (s *AuthService) lockedFor(key string, now time.Time) time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	f := s.failures[key]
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
	f := s.failures[key]
	if f == nil {
		if len(s.failures) >= maxTrackedNicknames {
			s.pruneLocked(now)
		}
		f = &loginFailures{}
		s.failures[key] = f
	}
	f.count++
	f.last = now
	if f.count >= s.Config.MaxFailures {
		f.lockedUntil = now.Add(s.lockout(f.count - s.Config.MaxFailures))
	}
}

// resetFailures forgets key's failures after a successful login.
func (s *AuthService) resetFailures(key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.failures, key)
}

// lockout returns LockoutBase doubled extra times, capped at LockoutMax (when > 0) and
// saturating instead of overflowing.
func (s *AuthService) lockout(extra int) time.Duration {
	d, limit := s.Config.LockoutBase, s.Config.LockoutMax
	if d <= 0 {
		return 0
	}
	for i := 0; i < extra; i++ {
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

// pruneLocked drops entries that are not locked and idle for longer than the longest
// lock-out. The caller holds s.mu.
func (s *AuthService) pruneLocked(now time.Time) {
	idle := max(s.Config.LockoutMax, s.Config.LockoutBase)
	for k, f := range s.failures {
		if !now.Before(f.lockedUntil) && now.Sub(f.last) > idle {
			delete(s.failures, k)
		}
	}
}
