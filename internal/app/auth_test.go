package app

import (
	"context"
	"errors"
	"fmt"
	"math"
	"sync"
	"testing"
	"time"

	"github.com/KauaMelchioretto/filebox-backend/internal/domain"
)

type authEnv struct {
	clock    *fakeClock
	users    *fakeUsers
	hasher   *fakeHasher
	keys     *fakeKeys
	sessions *fakeSessions
	svc      *AuthService
}

func newAuthEnv() *authEnv {
	e := &authEnv{
		clock:    newFakeClock(),
		users:    newFakeUsers(),
		hasher:   &fakeHasher{},
		keys:     &fakeKeys{},
		sessions: newFakeSessions(),
	}
	e.svc = &AuthService{
		Users:    e.users,
		Hasher:   e.hasher,
		Keys:     e.keys,
		Sessions: e.sessions,
		Clock:    e.clock,
		Config: AuthConfig{
			Registration:  RegistrationOpen,
			SessionMaxAge: 24 * time.Hour,
			MaxFailures:   3,
			LockoutBase:   time.Minute,
			LockoutMax:    4 * time.Minute,
		},
	}
	return e
}

const goodPassword = "correct horse battery"

func TestRegister(t *testing.T) {
	ctx := context.Background()
	e := newAuthEnv()

	u, err := e.svc.Register(ctx, "Alice", goodPassword, "")
	wantErr(t, err, nil)
	if !domain.ValidID(u.ID) || u.Nickname != "Alice" || !u.CreatedAt.Equal(e.clock.Now()) {
		t.Fatalf("user = %+v", u)
	}
	stored, err := e.users.GetByNickname(ctx, "alice")
	wantErr(t, err, nil)
	if stored.PasswordHash != "hash:"+goodPassword {
		t.Fatalf("password hash = %q", stored.PasswordHash)
	}
	dek, err := e.keys.Unwrap(goodPassword, u.ID, stored.WrappedKey)
	if err != nil || len(dek) != 32 {
		t.Fatalf("wrapped key is not bound to the user id: %v", err)
	}
}

func TestRegisterErrors(t *testing.T) {
	cases := []struct {
		name     string
		nickname string
		password string
		setup    func(e *authEnv)
		ctx      func() context.Context
		want     error
	}{
		{name: "short nickname", nickname: "al", password: goodPassword, want: domain.ErrInvalidInput},
		{name: "bad nickname char", nickname: "al ice", password: goodPassword, want: domain.ErrInvalidInput},
		{name: "short password", nickname: "alice", password: "short", want: domain.ErrInvalidInput},
		{
			name: "duplicate nickname, other case", nickname: "ALICE", password: goodPassword,
			setup: func(e *authEnv) {
				if _, err := e.svc.Register(context.Background(), "alice", goodPassword, ""); err != nil {
					panic(err)
				}
			},
			want: domain.ErrNicknameTaken,
		},
		{name: "hasher fails", nickname: "alice", password: goodPassword, setup: func(e *authEnv) { e.hasher.hashErr = errBoom }, want: errBoom},
		{name: "data key fails", nickname: "alice", password: goodPassword, setup: func(e *authEnv) { e.keys.newErr = errBoom }, want: errBoom},
		{name: "wrap fails", nickname: "alice", password: goodPassword, setup: func(e *authEnv) { e.keys.wrapErr = errBoom }, want: errBoom},
		{name: "repository fails", nickname: "alice", password: goodPassword, setup: func(e *authEnv) { e.users.createErr = errBoom }, want: errBoom},
		{
			name: "context cancelled", nickname: "alice", password: goodPassword,
			ctx: func() context.Context {
				ctx, cancel := context.WithCancel(context.Background())
				cancel()
				return ctx
			},
			want: context.Canceled,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newAuthEnv()
			if tc.setup != nil {
				tc.setup(e)
			}
			ctx := context.Background()
			if tc.ctx != nil {
				ctx = tc.ctx()
			}
			_, err := e.svc.Register(ctx, tc.nickname, tc.password, "")
			wantErr(t, err, tc.want)
		})
	}
}

func TestLogin(t *testing.T) {
	ctx := context.Background()
	e := newAuthEnv()
	u, err := e.svc.Register(ctx, "alice", goodPassword, "")
	wantErr(t, err, nil)

	res, err := e.svc.Login(ctx, "ALICE", goodPassword)
	wantErr(t, err, nil)
	if want := e.clock.Now().Add(24 * time.Hour); !res.ExpiresAt.Equal(want) {
		t.Fatalf("ExpiresAt = %v, want %v", res.ExpiresAt, want)
	}
	sess, err := e.svc.Authenticate(ctx, res.Token)
	wantErr(t, err, nil)
	if sess.UserID != u.ID || sess.Nickname != "alice" || len(sess.DEK) != 32 || !sess.ExpiresAt.Equal(res.ExpiresAt) || !sess.CreatedAt.Equal(e.clock.Now()) {
		t.Fatalf("session = %+v", sess)
	}

	e.svc.Logout(ctx, res.Token)
	e.svc.Logout(ctx, "")        // ignored
	e.svc.Logout(ctx, "unknown") // ignored
	_, err = e.svc.Authenticate(ctx, res.Token)
	wantErr(t, err, domain.ErrUnauthorized)
}

func TestLoginErrors(t *testing.T) {
	cases := []struct {
		name     string
		nickname string
		password string
		setup    func(e *authEnv)
		want     error
	}{
		{name: "wrong password", nickname: "alice", password: "wrong password", want: domain.ErrInvalidCredentials},
		{name: "unknown nickname", nickname: "nobody", password: goodPassword, want: domain.ErrInvalidCredentials},
		{name: "invalid nickname", nickname: "a", password: goodPassword, want: domain.ErrInvalidInput},
		{name: "repository fails", nickname: "alice", password: goodPassword, setup: func(e *authEnv) { e.users.getErr = errBoom }, want: errBoom},
		{
			name: "malformed hash", nickname: "alice", password: goodPassword,
			setup: func(e *authEnv) {
				u := e.users.byNick["alice"]
				u.PasswordHash = "garbage"
				e.users.byNick["alice"] = u
			},
			want: nil, // checked below: any non-credential error
		},
		{name: "unwrap fails", nickname: "alice", password: goodPassword, setup: func(e *authEnv) { e.keys.unwrapErr = errBoom }, want: errBoom},
		{name: "session store fails", nickname: "alice", password: goodPassword, setup: func(e *authEnv) { e.sessions.createErr = errBoom }, want: errBoom},
		{
			name: "dummy hash fails", nickname: "nobody", password: goodPassword,
			setup: func(e *authEnv) { e.hasher.hashErr = errBoom }, want: errBoom,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newAuthEnv()
			if _, err := e.svc.Register(context.Background(), "alice", goodPassword, ""); err != nil {
				t.Fatal(err)
			}
			if tc.setup != nil {
				tc.setup(e)
			}
			_, err := e.svc.Login(context.Background(), tc.nickname, tc.password)
			if tc.want == nil {
				if err == nil || errors.Is(err, domain.ErrInvalidCredentials) {
					t.Fatalf("error = %v, want an internal error", err)
				}
				return
			}
			wantErr(t, err, tc.want)
		})
	}
}

func TestLoginUnknownNicknameSpendsComparableWork(t *testing.T) {
	e := newAuthEnv()
	_, before := e.hasher.counts()
	_, err := e.svc.Login(context.Background(), "nobody", goodPassword)
	wantErr(t, err, domain.ErrInvalidCredentials)
	_, err = e.svc.Login(context.Background(), "nobody2", goodPassword)
	wantErr(t, err, domain.ErrInvalidCredentials)
	hashes, after := e.hasher.counts()
	if after-before != 2 {
		t.Fatalf("verifications for unknown nicknames = %d, want 2", after-before)
	}
	if hashes != 1 {
		t.Fatalf("dummy hash computed %d times, want once", hashes)
	}
}

func TestLoginLockout(t *testing.T) {
	ctx := context.Background()
	e := newAuthEnv()
	if _, err := e.svc.Register(ctx, "alice", goodPassword, ""); err != nil {
		t.Fatal(err)
	}
	fail := func(nick string) error {
		_, err := e.svc.Login(ctx, nick, "wrong password")
		return err
	}
	wantRetry := func(err error, after time.Duration) {
		t.Helper()
		var ra *domain.RetryAfterError
		if !errors.As(err, &ra) || !errors.Is(err, domain.ErrTooManyAttempts) {
			t.Fatalf("error = %v, want RetryAfterError", err)
		}
		if ra.After != after {
			t.Fatalf("retry after %v, want %v", ra.After, after)
		}
	}

	// MaxFailures failures (mixed case: the counter is case-insensitive) are plain failures.
	for _, nick := range []string{"alice", "ALICE", "Alice"} {
		wantErr(t, fail(nick), domain.ErrInvalidCredentials)
	}
	// Locked now, even with the right password, and the lock is not extended by attempts.
	_, err := e.svc.Login(ctx, "alice", goodPassword)
	wantRetry(err, time.Minute)
	e.clock.Advance(20 * time.Second)
	wantRetry(fail("alice"), 40*time.Second)

	// Each further failure doubles the lock-out, capped at LockoutMax.
	e.clock.Advance(40 * time.Second)
	wantErr(t, fail("alice"), domain.ErrInvalidCredentials)
	wantRetry(fail("alice"), 2*time.Minute)
	e.clock.Advance(2 * time.Minute)
	wantErr(t, fail("alice"), domain.ErrInvalidCredentials)
	wantRetry(fail("alice"), 4*time.Minute)
	e.clock.Advance(4 * time.Minute)
	wantErr(t, fail("alice"), domain.ErrInvalidCredentials)
	wantRetry(fail("alice"), 4*time.Minute)

	// A success after the lock-out resets the counter.
	e.clock.Advance(4 * time.Minute)
	if _, err := e.svc.Login(ctx, "alice", goodPassword); err != nil {
		t.Fatalf("login after lock-out: %v", err)
	}
	wantErr(t, fail("alice"), domain.ErrInvalidCredentials)
	if _, err := e.svc.Login(ctx, "alice", goodPassword); err != nil {
		t.Fatalf("login after one failure: %v", err)
	}

	// Unknown nicknames are locked out the same way, independently of others.
	for range 3 {
		wantErr(t, fail("mallory"), domain.ErrInvalidCredentials)
	}
	wantRetry(fail("mallory"), time.Minute)
	if _, err := e.svc.Login(ctx, "alice", goodPassword); err != nil {
		t.Fatalf("other nickname affected: %v", err)
	}
}

func TestLoginLockoutDisabled(t *testing.T) {
	e := newAuthEnv()
	e.svc.Config.MaxFailures = 0
	for range 10 {
		_, err := e.svc.Login(context.Background(), "nobody", goodPassword)
		wantErr(t, err, domain.ErrInvalidCredentials)
	}
}

func TestLockoutDuration(t *testing.T) {
	cases := []struct {
		base, limit time.Duration
		extra       int
		want        time.Duration
	}{
		{base: time.Minute, limit: 0, extra: 0, want: time.Minute},
		{base: time.Minute, limit: 0, extra: 3, want: 8 * time.Minute},
		{base: time.Minute, limit: 5 * time.Minute, extra: 3, want: 5 * time.Minute},
		{base: time.Minute, limit: 5 * time.Minute, extra: 1 << 30, want: 5 * time.Minute},
		{base: time.Minute, limit: 0, extra: 1 << 30, want: math.MaxInt64},
		{base: 0, limit: time.Minute, extra: 5, want: 0},
	}
	for _, tc := range cases {
		t.Run(fmt.Sprintf("%v/%v/%d", tc.base, tc.limit, tc.extra), func(t *testing.T) {
			s := &AuthService{Config: AuthConfig{LockoutBase: tc.base, LockoutMax: tc.limit}}
			if got := s.lockout(tc.extra); got != tc.want {
				t.Fatalf("lockout = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestFailureTableIsPruned(t *testing.T) {
	e := newAuthEnv()
	start := e.clock.Now()
	for i := range maxTrackedNicknames {
		e.svc.recordFailure(fmt.Sprintf("n%d", i), start)
	}
	// Lock one entry so that it survives pruning.
	for range 3 {
		e.svc.recordFailure("locked", start.Add(time.Hour))
	}
	e.svc.recordFailure("fresh", start.Add(time.Hour))
	e.svc.mu.Lock()
	n := len(e.svc.failures)
	_, locked := e.svc.failures["locked"]
	e.svc.mu.Unlock()
	if n != 2 || !locked {
		t.Fatalf("failure table has %d entries (locked kept: %v), want 2", n, locked)
	}
}

func TestAuthenticate(t *testing.T) {
	ctx := context.Background()
	e := newAuthEnv()
	expired, _ := e.sessions.Create(domain.Session{UserID: "u", ExpiresAt: e.clock.Now().Add(-time.Second)})
	failing := &failingSessions{fakeSessions: e.sessions}

	cases := []struct {
		name  string
		token string
		svc   *AuthService
		want  error
	}{
		{name: "empty", token: "", want: domain.ErrUnauthorized},
		{name: "unknown", token: "nope", want: domain.ErrUnauthorized},
		{name: "expired", token: expired, want: domain.ErrUnauthorized},
		{name: "store error", token: "x", svc: &AuthService{Sessions: failing, Clock: e.clock}, want: errBoom},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			svc := e.svc
			if tc.svc != nil {
				svc = tc.svc
			}
			_, err := svc.Authenticate(ctx, tc.token)
			wantErr(t, err, tc.want)
		})
	}
	if _, err := e.sessions.Get(expired); err == nil {
		t.Fatal("expired session was not removed")
	}
}

type failingSessions struct{ *fakeSessions }

func (failingSessions) Get(string) (domain.Session, error) { return domain.Session{}, errBoom }

func TestLoginConcurrent(t *testing.T) {
	ctx := context.Background()
	e := newAuthEnv()
	e.svc.Config.MaxFailures = 1000
	if _, err := e.svc.Register(ctx, "alice", goodPassword, ""); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := range 50 {
		wg.Go(func() {
			pw := goodPassword
			if i%2 == 0 {
				pw = "wrong password"
			}
			_, _ = e.svc.Login(ctx, "alice", pw)
		})
	}
	wg.Wait()
	if _, err := e.svc.Login(ctx, "alice", goodPassword); err != nil {
		t.Fatal(err)
	}
}

func TestClockDefaultsToSystem(t *testing.T) {
	before := time.Now()
	if got := clockNow(nil); got.Before(before) {
		t.Fatalf("clockNow(nil) = %v", got)
	}
	if got := (SystemClock{}).Now(); got.Before(before) {
		t.Fatalf("SystemClock = %v", got)
	}
}
