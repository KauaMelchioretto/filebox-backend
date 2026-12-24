package app

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/KauaMelchioretto/filebox-backend/internal/domain"
)

func wantLocked(t *testing.T, err error, after time.Duration) {
	t.Helper()
	var ra *domain.RetryAfterError
	if !errors.As(err, &ra) || ra.After != after {
		t.Fatalf("error = %v, want a retry after %v", err, after)
	}
}

// T02: the stored creation decides, whatever the age of the invite.
func TestSignupCutoff(t *testing.T) {
	ctx := context.Background()
	e := newMFAEnv(t)
	e.svc.Config.Registration = RegistrationInvite
	e.users.invites = newFakeInvites()
	admin := &AdminService{Users: e.users, Invites: e.users.invites, Docs: newFakeDocs(), Clock: e.clock}
	codes := []string{mustInvite(t, admin, time.Hour).Code, mustInvite(t, admin, time.Hour).Code, mustInvite(t, admin, time.Hour).Code}

	before, err := e.svc.Register(ctx, "before", goodPassword, codes[0])
	wantErr(t, err, nil)
	if before.EnrollmentRequired || before.Challenge.ChallengeToken != "" {
		t.Fatalf("before the cutoff: %+v", before)
	}

	// The cutoff starts after Register read the policy and before the insert.
	e.repo.beforeInsert = func() { _, _ = e.mfa.StartSignupCutoff(ctx, e.clock.Now()) }
	during, err := e.svc.Register(ctx, "during", goodPassword, codes[1])
	wantErr(t, err, nil)
	if !during.EnrollmentRequired || during.Challenge.ChallengeToken == "" {
		t.Fatalf("during the cutoff: %+v", during)
	}
	e.repo.beforeInsert = nil

	// Closed enrollment refuses the account and keeps the invite.
	e.svc.Config.MFAEnrollment = false
	_, err = e.svc.Register(ctx, "after", goodPassword, codes[2])
	wantErr(t, err, domain.ErrEnrollmentClosed)
	if _, err := e.users.GetByNickname(ctx, "after"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("account created with enrollment closed: %v", err)
	}
	// An account that must enroll cannot sign in meanwhile with only its password.
	_, err = e.svc.Login(ctx, "during", goodPassword)
	wantErr(t, err, domain.ErrEnrollmentClosed)
	e.svc.Config.MFAEnrollment = true

	after, err := e.svc.Register(ctx, "after", goodPassword, codes[2])
	wantErr(t, err, nil)
	if !after.EnrollmentRequired || after.RecoveryKey == "" || after.Challenge.ExpiresIn != 10*time.Minute {
		t.Fatalf("after the cutoff: %+v", after)
	}
	e.login("before", goodPassword, LoginAuthenticated)
	e.login("after", goodPassword, LoginEnrollmentRequired)
}

// T02: administrators created or promoted at start-up under the administrators' policy.
func TestAdminPolicy(t *testing.T) {
	ctx := context.Background()
	e := newMFAEnv(t)
	e.register("alice")
	old := e.login("alice", goodPassword, LoginAuthenticated).Token
	e.svc.Config.MFARequireAdmin = true

	wantErr(t, e.svc.EnsureAdmin(ctx, "alice", goodPassword), nil)
	_, err := e.svc.Authenticate(ctx, old)
	wantErr(t, err, domain.ErrUnauthorized) // the promotion ended the weaker session
	e.login("alice", goodPassword, LoginEnrollmentRequired)

	wantErr(t, e.svc.EnsureAdmin(ctx, "root", goodPassword), nil)
	e.login("root", goodPassword, LoginEnrollmentRequired)
	e.svc.Config.MFARequireAdmin = false
	e.login("root", goodPassword, LoginAuthenticated)
}

// T03: an abandoned registration resumes with a login after a restart, without an invite.
func TestInterruptedRegistration(t *testing.T) {
	ctx := context.Background()
	e := newMFAEnv(t)
	_, _ = e.mfa.StartSignupCutoff(ctx, e.clock.Now())
	reg := e.register("alice")
	first, err := e.svc.StartRequiredEnrollment(ctx, reg.Challenge.ChallengeToken)
	wantErr(t, err, nil)
	if first.Account != "alice" || first.ExpiresIn != 10*time.Minute || first.URI == "" {
		t.Fatalf("setup = %+v", first)
	}

	e.restart()
	_, err = e.svc.StartRequiredEnrollment(ctx, reg.Challenge.ChallengeToken)
	wantErr(t, err, domain.ErrChallengeExpired)
	res := e.login("alice", goodPassword, LoginEnrollmentRequired)
	if e.sessionCount() != 0 {
		t.Fatal("a session exists before the factor is confirmed")
	}
	e.clock.Advance(4 * time.Minute)
	abandoned, err := e.svc.StartRequiredEnrollment(ctx, res.ChallengeToken)
	wantErr(t, err, nil)
	if abandoned.ExpiresIn != 6*time.Minute { // it cannot outlive the challenge that confirms it
		t.Fatalf("expires in %v", abandoned.ExpiresIn)
	}
	setup, err := e.svc.StartRequiredEnrollment(ctx, res.ChallengeToken)
	wantErr(t, err, nil)
	_, err = e.svc.ConfirmRequiredEnrollment(ctx, res.ChallengeToken, abandoned.ID, e.code(abandoned.Secret))
	wantErr(t, err, domain.ErrChallengeExpired) // replaced by the second start
	act, err := e.svc.ConfirmRequiredEnrollment(ctx, res.ChallengeToken, setup.ID, e.code(setup.Secret))
	wantErr(t, err, nil)
	if act.Status != LoginAuthenticated || len(act.RecoveryCodes) != 10 {
		t.Fatalf("activated = %+v", act)
	}
	dek, _ := e.keys.Unwrap(goodPassword, reg.ID, reg.WrappedKey)
	if !bytes.Equal(e.session(act.Token).DEK, dek) {
		t.Fatal("the session does not hold the account's data key")
	}
	e.checkWiped()
	e.login("alice", goodPassword, LoginMFARequired)
}

// The account and its one-time recovery key survive a challenge that cannot be created.
func TestRegisterWithoutChallenge(t *testing.T) {
	ctx := context.Background()
	e := newMFAEnv(t)
	_, _ = e.mfa.StartSignupCutoff(ctx, e.clock.Now())
	e.challenges.createErr = domain.ErrTooManyAttempts
	reg := e.register("alice")
	if !reg.EnrollmentRequired || reg.RecoveryKey == "" || reg.Challenge.ChallengeToken != "" {
		t.Fatalf("registration = %+v", reg)
	}
	_, err := e.svc.Login(ctx, "alice", goodPassword)
	wantLocked(t, err, time.Minute) // a full store says when to come back
	e.checkWiped()
	e.challenges.createErr = nil
	e.login("alice", goodPassword, LoginEnrollmentRequired)
}

// T06: activating an optional factor.
func TestOptionalActivation(t *testing.T) {
	ctx := context.Background()
	e := newMFAEnv(t)
	e.svc.Config.MFAReminders = true
	alice := e.register("alice")
	e.register("bob")
	bob := e.login("bob", goodPassword, LoginAuthenticated).Token
	other := e.login("alice", goodPassword, LoginAuthenticated).Token
	dek := e.session(other).DEK
	_, _ = e.tickets.Create(domain.Ticket{UserID: alice.ID})
	state := func() MFAState {
		t.Helper()
		u, _ := e.users.GetByID(ctx, alice.ID)
		st, err := e.svc.MFAState(ctx, u)
		wantErr(t, err, nil)
		return st
	}
	if got := state(); got != (MFAState{Available: true, ReminderDue: true}) {
		t.Fatalf("state before = %+v", got)
	}

	act, secret := e.enable("alice")
	if got := state(); !got.Enabled || !got.CanDisable || got.Required || got.ReminderDue || got.RecoveryCodesLeft != 10 || got.ConfirmedAt.IsZero() {
		t.Fatalf("state after = %+v", got)
	}
	_, err := e.svc.Authenticate(ctx, other)
	wantErr(t, err, domain.ErrUnauthorized)
	if len(e.tickets.m) != 0 {
		t.Fatal("an unused ticket survived the activation")
	}
	e.session(bob)
	if !bytes.Equal(e.session(act.Token).DEK, dek) {
		t.Fatal("data key lost")
	}

	// The activation code is spent, also after a restart; the next one works.
	used := e.code(secret)
	e.restart()
	res := e.login("alice", goodPassword, LoginMFARequired)
	if res.ExpiresIn != 5*time.Minute {
		t.Fatalf("challenge lasts %v", res.ExpiresIn)
	}
	_, err = e.svc.VerifyChallenge(ctx, res.ChallengeToken, used)
	wantErr(t, err, domain.ErrInvalidCode)
	in, err := e.svc.VerifyChallenge(ctx, res.ChallengeToken, e.nextCode(secret))
	wantErr(t, err, nil)
	if in.RecoveryCodeUsed || !bytes.Equal(e.session(in.Token).DEK, dek) {
		t.Fatalf("verified = %+v", in)
	}
	_, err = e.svc.VerifyChallenge(ctx, res.ChallengeToken, e.nextCode(secret))
	wantErr(t, err, domain.ErrChallengeExpired) // single use
	e.checkWiped()
}

// T07: a challenge opens nothing but its own step.
func TestChallengeScope(t *testing.T) {
	ctx := context.Background()
	e := newMFAEnv(t)
	e.register("alice")
	_, secret := e.enable("alice")
	_, _ = e.mfa.StartSignupCutoff(ctx, e.clock.Now())
	enroll := e.register("bob").Challenge.ChallengeToken
	verify := e.login("alice", goodPassword, LoginMFARequired).ChallengeToken

	for _, tok := range []string{enroll, verify} {
		_, err := e.svc.Authenticate(ctx, tok)
		wantErr(t, err, domain.ErrUnauthorized)
	}
	_, err := e.svc.StartRequiredEnrollment(ctx, verify)
	wantErr(t, err, domain.ErrChallengeExpired)
	_, err = e.svc.VerifyChallenge(ctx, enroll, e.nextCode(secret))
	wantErr(t, err, domain.ErrChallengeExpired)

	// Bob's challenge does not confirm Alice's enrollment.
	res, err := e.svc.VerifyChallenge(ctx, verify, e.nextCode(secret))
	wantErr(t, err, nil)
	setup, err := e.svc.StartEnrollment(ctx, e.session(res.Token), res.Token, goodPassword, e.nextCode(secret))
	wantErr(t, err, nil)
	_, err = e.svc.ConfirmRequiredEnrollment(ctx, enroll, setup.ID, e.code(setup.Secret))
	wantErr(t, err, domain.ErrChallengeExpired)
	e.checkWiped()
}

// raceCalls starts every call at once and returns how many succeeded and the other errors.
func raceCalls(calls []func() error) (ok int, errs []error) {
	var wg sync.WaitGroup
	var mu sync.Mutex
	start := make(chan struct{})
	for _, call := range calls {
		wg.Go(func() {
			<-start
			err := call()
			mu.Lock()
			defer mu.Unlock()
			if err == nil {
				ok++
			} else {
				errs = append(errs, err)
			}
		})
	}
	close(start)
	wg.Wait()
	return ok, errs
}

// T09: of concurrent uses of one proof only one succeeds.
func TestConcurrentProofs(t *testing.T) {
	ctx := context.Background()
	for _, kind := range []string{"totp", "recovery code"} {
		t.Run(kind, func(t *testing.T) {
			e := newMFAEnv(t)
			e.register("alice")
			act, secret := e.enable("alice")
			proof := act.RecoveryCodes[0]
			if kind == "totp" {
				proof = e.nextCode(secret)
			}
			var calls []func() error
			for range 4 {
				tok := e.login("alice", goodPassword, LoginMFARequired).ChallengeToken
				calls = append(calls, func() error {
					_, err := e.svc.VerifyChallenge(ctx, tok, proof)
					return err
				})
			}
			ok, errs := raceCalls(calls)
			if ok != 1 || e.sessionCount() != 2 { // the activation's and the winner's
				t.Fatalf("%d logins succeeded, %d sessions, errors %v", ok, e.sessionCount(), errs)
			}
			for _, err := range errs {
				wantErr(t, err, domain.ErrInvalidCode)
			}
		})
	}
	t.Run("confirmations with sessions", func(t *testing.T) {
		e := newMFAEnv(t)
		reg := e.register("alice")
		a, b := e.login("alice", goodPassword, LoginAuthenticated).Token, e.login("alice", goodPassword, LoginAuthenticated).Token
		setup, err := e.svc.StartEnrollment(ctx, e.session(a), a, goodPassword, "")
		wantErr(t, err, nil)
		var calls []func() error
		for _, tok := range []string{a, b, a, b} {
			sess, code := e.session(tok), e.code(setup.Secret)
			calls = append(calls, func() error {
				_, err := e.svc.ConfirmEnrollment(ctx, sess, tok, setup.ID, code)
				return err
			})
		}
		ok, errs := raceCalls(calls)
		if ok != 1 || e.sessionCount() != 1 || len(e.mfa.codes) != 1 {
			t.Fatalf("%d confirmations, %d sessions, %d batches, errors %v", ok, e.sessionCount(), len(e.mfa.codes), errs)
		}
		if left, _ := e.mfa.RecoveryCodesLeft(ctx, reg.ID); left != 10 {
			t.Fatalf("%d recovery codes", left)
		}
	})
	t.Run("confirmations with challenges", func(t *testing.T) {
		e := newMFAEnv(t)
		_, _ = e.mfa.StartSignupCutoff(ctx, e.clock.Now())
		a := e.register("alice").Challenge.ChallengeToken
		b := e.login("alice", goodPassword, LoginEnrollmentRequired).ChallengeToken
		setup, err := e.svc.StartRequiredEnrollment(ctx, a)
		wantErr(t, err, nil)
		var calls []func() error
		for _, tok := range []string{a, b, a, b} {
			calls = append(calls, func() error {
				_, err := e.svc.ConfirmRequiredEnrollment(ctx, tok, setup.ID, e.code(setup.Secret))
				return err
			})
		}
		ok, errs := raceCalls(calls)
		if ok != 1 || e.sessionCount() != 1 || len(e.challenges.m) != 0 {
			t.Fatalf("%d confirmations, %d sessions, errors %v", ok, e.sessionCount(), errs)
		}
		for _, err := range errs {
			wantErr(t, err, domain.ErrChallengeExpired)
		}
		e.checkWiped()
	})
}

// T10: expiry, exhaustion and the account's own lock-out.
func TestChallengeLimits(t *testing.T) {
	ctx := context.Background()
	e := newMFAEnv(t)
	e.register("alice")
	_, secret := e.enable("alice")

	tok := e.login("alice", goodPassword, LoginMFARequired).ChallengeToken
	e.clock.Advance(5 * time.Minute)
	_, err := e.svc.VerifyChallenge(ctx, tok, e.code(secret))
	wantErr(t, err, domain.ErrChallengeExpired)

	tok = e.login("alice", goodPassword, LoginMFARequired).ChallengeToken
	for range 5 {
		_, err = e.svc.VerifyChallenge(ctx, tok, e.wrongCode(secret))
		wantErr(t, err, domain.ErrInvalidCode)
	}
	_, err = e.svc.VerifyChallenge(ctx, tok, e.code(secret))
	wantErr(t, err, domain.ErrChallengeExpired)

	// Neither a valid password nor a new challenge clears the lock, and it keeps doubling.
	for _, wait := range []time.Duration{time.Minute, 2 * time.Minute, 4 * time.Minute, 8 * time.Minute, 15 * time.Minute, 15 * time.Minute} {
		tok = e.login("alice", goodPassword, LoginMFARequired).ChallengeToken
		_, err = e.svc.VerifyChallenge(ctx, tok, e.code(secret))
		wantLocked(t, err, wait)
		e.clock.Advance(wait)
		tok = e.login("alice", goodPassword, LoginMFARequired).ChallengeToken
		_, err = e.svc.VerifyChallenge(ctx, tok, "malformed")
		wantErr(t, err, domain.ErrInvalidCode)
	}
	if e.sessionCount() != 1 { // only the one of the activation
		t.Fatalf("%d sessions", e.sessionCount())
	}

	// An accepted code clears it.
	e.clock.Advance(15 * time.Minute)
	tok = e.login("alice", goodPassword, LoginMFARequired).ChallengeToken
	_, err = e.svc.VerifyChallenge(ctx, tok, e.code(secret))
	wantErr(t, err, nil)
	tok = e.login("alice", goodPassword, LoginMFARequired).ChallengeToken
	for range 4 {
		_, err = e.svc.VerifyChallenge(ctx, tok, e.wrongCode(secret))
		wantErr(t, err, domain.ErrInvalidCode)
	}
	_, err = e.svc.VerifyChallenge(ctx, tok, e.nextCode(secret))
	wantErr(t, err, nil)
	e.checkWiped()
}

// Wrong codes also exhaust an enrollment, and the login resumes from the password.
func TestEnrollmentLimits(t *testing.T) {
	ctx := context.Background()
	e := newMFAEnv(t)
	_, _ = e.mfa.StartSignupCutoff(ctx, e.clock.Now())
	tok := e.register("alice").Challenge.ChallengeToken
	setup, err := e.svc.StartRequiredEnrollment(ctx, tok)
	wantErr(t, err, nil)
	for range 5 {
		_, err = e.svc.ConfirmRequiredEnrollment(ctx, tok, setup.ID, e.wrongCode(setup.Secret))
		wantErr(t, err, domain.ErrInvalidCode)
	}
	_, err = e.svc.ConfirmRequiredEnrollment(ctx, tok, setup.ID, e.code(setup.Secret))
	wantErr(t, err, domain.ErrChallengeExpired)
	tok = e.login("alice", goodPassword, LoginEnrollmentRequired).ChallengeToken
	setup, err = e.svc.StartRequiredEnrollment(ctx, tok)
	wantErr(t, err, nil)
	_, err = e.svc.ConfirmRequiredEnrollment(ctx, tok, setup.ID, e.code(setup.Secret))
	wantLocked(t, err, time.Minute)
	e.clock.Advance(time.Minute)
	_, err = e.svc.ConfirmRequiredEnrollment(ctx, tok, setup.ID, e.code(setup.Secret))
	wantErr(t, err, nil)
	e.checkWiped()
}

// The password's counter and the factor's do not touch each other.
func TestIndependentCounters(t *testing.T) {
	ctx := context.Background()
	e := newMFAEnv(t)
	e.register("alice")
	act, secret := e.enable("alice")
	for range 4 {
		_, err := e.svc.Reauthenticate(ctx, e.session(act.Token), act.Token, goodPassword, e.wrongCode(secret))
		wantErr(t, err, domain.ErrInvalidCode)
	}
	for range 2 { // MaxFailures is 3
		_, err := e.svc.Login(ctx, "alice", "wrong password")
		wantErr(t, err, domain.ErrInvalidCredentials)
	}
	tok := e.login("alice", goodPassword, LoginMFARequired).ChallengeToken // resets the password's
	_, err := e.svc.VerifyChallenge(ctx, tok, e.wrongCode(secret))
	wantErr(t, err, domain.ErrInvalidCode) // the 5th wrong code
	_, err = e.svc.VerifyChallenge(ctx, tok, e.nextCode(secret))
	wantLocked(t, err, 30*time.Second)
	_, err = e.svc.Login(ctx, "alice", "wrong password")
	wantErr(t, err, domain.ErrInvalidCredentials)
}

// T11: password and recovery key changes keep the factor, the policy and the data key.
func TestCredentialChangesWithFactor(t *testing.T) {
	ctx := context.Background()
	e := newMFAEnv(t)
	_, _ = e.mfa.StartSignupCutoff(ctx, e.clock.Now())
	reg := e.register("alice")
	setup, err := e.svc.StartRequiredEnrollment(ctx, reg.Challenge.ChallengeToken)
	wantErr(t, err, nil)
	act, err := e.svc.ConfirmRequiredEnrollment(ctx, reg.Challenge.ChallengeToken, setup.ID, e.code(setup.Secret))
	wantErr(t, err, nil)
	tok, secret := act.Token, setup.Secret
	dek := e.session(tok).DEK
	pending := func() string {
		t.Helper()
		_, _ = e.tickets.Create(domain.Ticket{UserID: reg.ID})
		return e.login("alice", goodPassword, LoginMFARequired).ChallengeToken
	}
	checkRevoked := func(challenge string) {
		t.Helper()
		_, err := e.challenges.Get(challenge, domain.ChallengeVerify)
		wantErr(t, err, domain.ErrChallengeExpired)
		if len(e.tickets.m) != 0 {
			t.Fatal("ticket survived")
		}
	}

	// Without the code nothing changes.
	wantErr(t, e.svc.ChangePassword(ctx, e.session(tok), tok, goodPassword, newPassword, ""), domain.ErrCodeRequired)
	wantErr(t, e.svc.ChangePassword(ctx, e.session(tok), tok, goodPassword, newPassword, e.wrongCode(secret)), domain.ErrInvalidCode)
	_, err = e.svc.RegenerateRecoveryKey(ctx, e.session(tok), tok, goodPassword, "")
	wantErr(t, err, domain.ErrCodeRequired)
	e.login("alice", goodPassword, LoginMFARequired)

	ch := pending()
	key, err := e.svc.RegenerateRecoveryKey(ctx, e.session(tok), tok, goodPassword, e.nextCode(secret))
	wantErr(t, err, nil)
	checkRevoked(ch)
	ch = pending()
	wantErr(t, e.svc.ChangePassword(ctx, e.session(tok), tok, goodPassword, newPassword, e.nextCode(secret)), nil)
	checkRevoked(ch)
	e.session(tok)

	_, err = e.svc.Recover(ctx, "alice", reg.RecoveryKey, goodPassword)
	wantErr(t, err, domain.ErrInvalidCredentials)
	_, err = e.svc.Recover(ctx, "alice", key, goodPassword)
	wantErr(t, err, nil)
	if e.sessionCount() != 0 {
		t.Fatal("sessions survived the recovery")
	}
	u, _ := e.users.GetByID(ctx, reg.ID)
	if !u.MFARequiredAtSignup {
		t.Fatal("the recovery dropped the policy")
	}
	res := e.login("alice", goodPassword, LoginMFARequired)
	in, err := e.svc.VerifyChallenge(ctx, res.ChallengeToken, e.nextCode(secret))
	wantErr(t, err, nil)
	if !bytes.Equal(e.session(in.Token).DEK, dek) {
		t.Fatal("documents would be unreadable")
	}
}

// T12: a lost phone: sign in with a recovery code, replace the authenticator, regenerate codes.
func TestRecoveryCodeAndReplacement(t *testing.T) {
	ctx := context.Background()
	e := newMFAEnv(t)
	e.register("alice")
	act, oldSecret := e.enable("alice")

	in, err := e.svc.VerifyChallenge(ctx, e.login("alice", goodPassword, LoginMFARequired).ChallengeToken, act.RecoveryCodes[0])
	wantErr(t, err, nil)
	if !in.RecoveryCodeUsed || in.RecoveryCodesLeft != 9 {
		t.Fatalf("verified = %+v", in)
	}
	// Only the session that used the recovery code may leave the code out.
	_, err = e.svc.StartEnrollment(ctx, e.session(act.Token), act.Token, goodPassword, "")
	wantErr(t, err, domain.ErrCodeRequired)
	_, err = e.svc.StartEnrollment(ctx, e.session(in.Token), in.Token, "wrong password", "")
	wantErr(t, err, domain.ErrInvalidCredentials)
	setup, err := e.svc.StartEnrollment(ctx, e.session(in.Token), in.Token, goodPassword, "")
	wantErr(t, err, nil)

	// Until the confirmation the old authenticator is the valid one.
	_, err = e.svc.Reauthenticate(ctx, e.session(in.Token), in.Token, goodPassword, e.nextCode(oldSecret))
	wantErr(t, err, nil)
	_, err = e.svc.ConfirmEnrollment(ctx, e.session(in.Token), in.Token, setup.ID, act.RecoveryCodes[1])
	wantErr(t, err, domain.ErrInvalidCode) // only the new authenticator confirms itself
	swapped, err := e.svc.ConfirmEnrollment(ctx, e.session(in.Token), in.Token, setup.ID, e.nextCode(setup.Secret))
	wantErr(t, err, nil)
	if e.sessionCount() != 1 {
		t.Fatalf("%d sessions after the replacement", e.sessionCount())
	}
	reauth := func(code string) error {
		_, err := e.svc.Reauthenticate(ctx, e.session(swapped.Token), swapped.Token, goodPassword, code)
		return err
	}
	wantErr(t, reauth(e.nextCode(oldSecret)), domain.ErrInvalidCode)
	wantErr(t, reauth(act.RecoveryCodes[2]), domain.ErrInvalidCode)
	wantErr(t, reauth(swapped.RecoveryCodes[0]), nil)
	wantErr(t, reauth(swapped.RecoveryCodes[0]), domain.ErrInvalidCode)

	// Re-authenticating with a recovery code opened the same ten minutes, and no more.
	e.clock.Advance(10 * time.Minute)
	_, err = e.svc.StartEnrollment(ctx, e.session(swapped.Token), swapped.Token, goodPassword, "")
	wantErr(t, err, nil)
	e.clock.Advance(time.Second)
	_, err = e.svc.StartEnrollment(ctx, e.session(swapped.Token), swapped.Token, goodPassword, "")
	wantErr(t, err, domain.ErrCodeRequired)

	fresh, err := e.svc.RegenerateRecoveryCodes(ctx, e.session(swapped.Token), swapped.Token, goodPassword, e.code(setup.Secret))
	wantErr(t, err, nil)
	if len(fresh) != 10 {
		t.Fatalf("%d codes", len(fresh))
	}
	wantErr(t, reauth(swapped.RecoveryCodes[1]), domain.ErrInvalidCode)
	wantErr(t, reauth(fresh[0]), nil)
	e.checkWiped()
}

// T12: only optional accounts may turn the factor off.
func TestDisable(t *testing.T) {
	ctx := context.Background()
	e := newMFAEnv(t)
	e.svc.Config.MFAReminders = true
	reg := e.register("alice")
	tok := e.login("alice", goodPassword, LoginAuthenticated).Token
	wantErr(t, e.svc.DisableMFA(ctx, e.session(tok), tok, goodPassword, "000000"), domain.ErrMFANotEnabled)
	_, err := e.svc.RegenerateRecoveryCodes(ctx, e.session(tok), tok, goodPassword, "000000")
	wantErr(t, err, domain.ErrMFANotEnabled)

	act, secret := e.enable("alice")
	in, err := e.svc.VerifyChallenge(ctx, e.login("alice", goodPassword, LoginMFARequired).ChallengeToken, e.nextCode(secret))
	wantErr(t, err, nil)
	setRequired := func(on bool) {
		wantErr(t, e.users.update(reg.ID, func(u *domain.User) { u.MFARequiredAtSignup = on }), nil)
	}
	setRequired(true)
	last := e.mfa.factors[reg.ID].LastStep
	wantErr(t, e.svc.DisableMFA(ctx, e.session(in.Token), in.Token, goodPassword, e.nextCode(secret)), domain.ErrMFARequiredByPolicy)
	if e.mfa.factors[reg.ID].LastStep != last {
		t.Fatal("a refused request spent the code")
	}
	setRequired(false)
	wantErr(t, e.svc.DisableMFA(ctx, e.session(in.Token), in.Token, goodPassword, ""), domain.ErrCodeRequired)
	wantErr(t, e.svc.DisableMFA(ctx, e.session(in.Token), in.Token, goodPassword, e.code(secret)), nil)
	e.session(in.Token)
	_, err = e.svc.Authenticate(ctx, act.Token)
	wantErr(t, err, domain.ErrUnauthorized)

	due := func() bool {
		u, _ := e.users.GetByID(ctx, reg.ID)
		st, err := e.svc.MFAState(ctx, u)
		wantErr(t, err, nil)
		return st.ReminderDue
	}
	e.clock.Advance(7*24*time.Hour - time.Second)
	if due() {
		t.Fatal("reminder due before seven days")
	}
	e.clock.Advance(time.Second)
	if !due() {
		t.Fatal("reminder not due after seven days")
	}
	at, err := e.svc.SnoozeMFAReminder(ctx, domain.Session{UserID: reg.ID})
	wantErr(t, err, nil)
	if due() || !at.Equal(e.clock.Now().Add(7*24*time.Hour)) {
		t.Fatalf("snoozed until %v", at)
	}
}

// T13: a failure never gives a session nor loses the previous factor.
func TestActivationFailures(t *testing.T) {
	ctx := context.Background()
	e := newMFAEnv(t)
	reg := e.register("alice")
	act, oldSecret := e.enable("alice")
	old := e.mfa.factors[reg.ID]
	setup, err := e.svc.StartEnrollment(ctx, e.session(act.Token), act.Token, goodPassword, e.nextCode(oldSecret))
	wantErr(t, err, nil)
	confirm := func() error {
		_, err := e.svc.ConfirmEnrollment(ctx, e.session(act.Token), act.Token, setup.ID, e.code(setup.Secret))
		return err
	}

	e.mfa.failNext = errBoom
	wantErr(t, confirm(), errBoom)
	e.sealer.versions = nil
	wantErr(t, confirm(), domain.ErrEnrollmentClosed)
	// Neither password only, nor a challenge nobody could answer.
	_, err = e.svc.Login(ctx, "alice", goodPassword)
	wantErr(t, err, domain.ErrMFAUnavailable)
	_, err = e.svc.Reauthenticate(ctx, e.session(act.Token), act.Token, goodPassword, act.RecoveryCodes[0])
	wantErr(t, err, domain.ErrMFAUnavailable)
	e.sealer.versions = []int{1}
	if got := e.mfa.factors[reg.ID]; got.ID != old.ID || len(e.mfa.codes[old.ID]) != 10 || e.sessionCount() != 1 {
		t.Fatalf("previous factor changed: %+v", got)
	}

	// The same code confirms once the failure is over.
	wantErr(t, confirm(), nil)
	if got := e.mfa.factors[reg.ID]; got.ID == old.ID || len(e.mfa.factors) != 1 {
		t.Fatal("factor not replaced")
	}
	// The answer was lost: the old session is gone, and a login asks for the code.
	_, err = e.svc.ConfirmEnrollment(ctx, domain.Session{UserID: reg.ID, DEK: []byte{1}}, act.Token, setup.ID, e.code(setup.Secret))
	wantErr(t, err, domain.ErrUnauthorized)
	tok := e.login("alice", goodPassword, LoginMFARequired).ChallengeToken

	e.mfa.failNext = errBoom
	_, err = e.svc.VerifyChallenge(ctx, tok, e.nextCode(setup.Secret))
	wantErr(t, err, errBoom)
	e.sessions.createErr = errBoom
	_, err = e.svc.VerifyChallenge(ctx, tok, e.code(setup.Secret))
	wantErr(t, err, errBoom)
	if e.sessionCount() != 1 {
		t.Fatalf("%d sessions", e.sessionCount())
	}
	e.sessions.createErr = nil
	e.enrollments.putErr = domain.ErrTooManyAttempts
	tok = e.login("alice", goodPassword, LoginMFARequired).ChallengeToken
	in, err := e.svc.VerifyChallenge(ctx, tok, e.nextCode(setup.Secret))
	wantErr(t, err, nil)
	_, err = e.svc.StartEnrollment(ctx, e.session(in.Token), in.Token, goodPassword, e.nextCode(setup.Secret))
	wantLocked(t, err, time.Minute)
	e.checkWiped()

	e.mfa.readErr = errBoom // a policy that cannot be read is not "no factor"
	_, err = e.svc.Login(ctx, "alice", goodPassword)
	wantErr(t, err, errBoom)
}

// The account changes between the password check and the session.
func TestLoginRevocationRace(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name   string
		change func(e *mfaEnv, id string)
		want   error
	}{
		{"deactivated", func(e *mfaEnv, id string) { e.setStatus(id, domain.UserInactive) }, domain.ErrAccountInactive},
		{"deletion started", func(e *mfaEnv, id string) { e.setStatus(id, domain.UserDeleting) }, domain.ErrAccountInactive},
		{"password changed", func(e *mfaEnv, id string) {
			wantErr(e.t, e.users.update(id, func(u *domain.User) { u.PasswordHash = "hash:other" }), nil)
		}, domain.ErrInvalidCredentials},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newMFAEnv(t)
			reg := e.register("alice")
			e.hook.onUnwrap = func() { tc.change(e, reg.ID) }
			_, err := e.svc.Login(ctx, "alice", goodPassword)
			wantErr(t, err, tc.want)
			if e.sessionCount() != 0 {
				t.Fatal("a session slipped in")
			}
		})
	}
	t.Run("factor activated", func(t *testing.T) {
		e := newMFAEnv(t)
		e.register("alice")
		e.hook.onUnwrap = func() {
			e.hook.onUnwrap = nil
			e.enable("alice")
		}
		e.login("alice", goodPassword, LoginMFARequired)
	})
	t.Run("many logins", func(t *testing.T) {
		e := newMFAEnv(t)
		reg := e.register("alice")
		var wg sync.WaitGroup
		for range 50 {
			wg.Go(func() {
				_, err := e.svc.Login(ctx, "alice", goodPassword)
				if err != nil && !errors.Is(err, domain.ErrAccountInactive) {
					t.Errorf("login: %v", err)
				}
			})
		}
		wg.Go(func() { e.setStatus(reg.ID, domain.UserInactive) })
		wg.Wait()
		if e.sessionCount() != 0 {
			t.Fatalf("%d sessions outlived the revocation", e.sessionCount())
		}
	})
}

// An operation whose session is revoked while the password is verified changes nothing.
func TestSessionRevokedMeanwhile(t *testing.T) {
	ctx := context.Background()
	e := newMFAEnv(t)
	e.register("alice")
	tok := e.login("alice", goodPassword, LoginAuthenticated).Token
	sess := e.session(tok)
	e.svc.Logout(ctx, tok)
	wantErr(t, e.svc.ChangePassword(ctx, sess, tok, goodPassword, newPassword, ""), domain.ErrUnauthorized)
	_, err := e.svc.StartEnrollment(ctx, sess, tok, goodPassword, "")
	wantErr(t, err, domain.ErrUnauthorized)
	e.login("alice", goodPassword, LoginAuthenticated)
}

func TestInactiveAndDeletingAccounts(t *testing.T) {
	ctx := context.Background()
	e := newMFAEnv(t)
	reg := e.register("alice")
	tok := e.login("alice", goodPassword, LoginAuthenticated).Token
	setStatus := func(st domain.UserStatus) {
		t.Helper()
		wantErr(t, e.users.update(reg.ID, func(u *domain.User) { u.Status = st }), nil)
	}

	// Even a session that was not revoked is refused, and dropped.
	setStatus(domain.UserInactive)
	_, err := e.svc.Authenticate(ctx, tok)
	wantErr(t, err, domain.ErrUnauthorized)
	if e.sessionCount() != 0 {
		t.Fatal("session kept")
	}
	_, err = e.svc.Login(ctx, "alice", "wrong password")
	wantErr(t, err, domain.ErrInvalidCredentials) // the state is not revealed
	_, err = e.svc.Login(ctx, "alice", goodPassword)
	wantErr(t, err, domain.ErrAccountInactive)

	key, err := e.svc.Recover(ctx, "alice", reg.RecoveryKey, newPassword)
	wantErr(t, err, nil)
	_, err = e.svc.Login(ctx, "alice", newPassword)
	wantErr(t, err, domain.ErrAccountInactive)
	wantErr(t, e.svc.EnsureAdmin(ctx, "alice", goodPassword), domain.ErrAccountInactive)

	setStatus(domain.UserDeleting)
	_, err = e.svc.Recover(ctx, "alice", key, goodPassword)
	wantErr(t, err, domain.ErrInvalidCredentials)
	wantErr(t, e.users.update(reg.ID, func(u *domain.User) { u.PasswordHash = "" }), nil) // wiped
	_, err = e.svc.Login(ctx, "alice", newPassword)
	wantErr(t, err, domain.ErrInvalidCredentials)
	wantErr(t, e.svc.EnsureAdmin(ctx, "alice", goodPassword), domain.ErrAccountDeleting)
	u, _ := e.users.GetByID(ctx, reg.ID)
	if u.Role == domain.RoleAdmin || u.Status != domain.UserDeleting {
		t.Fatalf("user = %+v", u)
	}
}

func TestAuthorizeAdmin(t *testing.T) {
	ctx := context.Background()
	e := newMFAEnv(t)
	reg := e.register("alice")
	tok := e.login("alice", goodPassword, LoginAuthenticated).Token
	stale := e.session(tok)
	stale.Role = domain.RoleAdmin // what the session says does not count
	wantErr(t, e.svc.AuthorizeAdmin(ctx, stale), domain.ErrForbidden)

	wantErr(t, e.users.SetRole(ctx, reg.ID, domain.RoleAdmin), nil)
	if got := e.session(tok).Role; got != domain.RoleAdmin {
		t.Fatalf("role = %q, want the stored one", got)
	}
	wantErr(t, e.svc.AuthorizeAdmin(ctx, e.session(tok)), nil)
	e.svc.Config.MFARequireAdmin = true
	wantErr(t, e.svc.AuthorizeAdmin(ctx, e.session(tok)), domain.ErrMFAEnrollmentRequired)
	setup, err := e.svc.StartEnrollment(ctx, e.session(tok), tok, goodPassword, "")
	wantErr(t, err, nil)
	act, err := e.svc.ConfirmEnrollment(ctx, e.session(tok), tok, setup.ID, e.code(setup.Secret))
	wantErr(t, err, nil)
	sess := e.session(act.Token)
	wantErr(t, e.svc.AuthorizeAdmin(ctx, sess), nil)

	wantErr(t, e.svc.RequireRecentAuth(sess), nil)
	e.clock.Advance(5*time.Minute + time.Second)
	wantErr(t, e.svc.RequireRecentAuth(sess), domain.ErrReauthRequired)
	wantErr(t, e.svc.RequireRecentAuth(domain.Session{}), domain.ErrReauthRequired)
	_, err = e.svc.Reauthenticate(ctx, sess, act.Token, goodPassword, "")
	wantErr(t, err, domain.ErrCodeRequired)
	wantErr(t, e.svc.RequireRecentAuth(e.session(act.Token)), domain.ErrReauthRequired)
	until, err := e.svc.Reauthenticate(ctx, sess, act.Token, goodPassword, e.code(setup.Secret))
	wantErr(t, err, nil)
	if !until.Equal(e.clock.Now().Add(5 * time.Minute)) {
		t.Fatalf("valid until %v", until)
	}
	wantErr(t, e.svc.RequireRecentAuth(e.session(act.Token)), nil)

	e.setStatus(reg.ID, domain.UserInactive)
	wantErr(t, e.svc.AuthorizeAdmin(ctx, sess), domain.ErrUnauthorized)
	wantErr(t, e.svc.AuthorizeAdmin(ctx, domain.Session{UserID: "gone"}), domain.ErrUnauthorized)
}

func TestResealFactors(t *testing.T) {
	ctx := context.Background()
	e := newMFAEnv(t)
	alice, bob := e.register("alice"), e.register("bob")
	_, secret := e.enable("alice")
	e.sealer.versions = []int{2}
	e.enable("bob")
	reseal := func(want int, wantE error) {
		t.Helper()
		n, err := e.svc.ResealFactors(ctx)
		wantErr(t, err, wantE)
		if n != want {
			t.Fatalf("resealed %d, want %d", n, want)
		}
	}

	e.sealer.versions = nil
	reseal(0, domain.ErrMFAUnavailable) // factors and no key
	e.sealer.versions = []int{2, 3}     // alice's key 1 is missing: bob's factor is not held back
	reseal(1, domain.ErrMFAUnavailable)
	if e.mfa.factors[bob.ID].KeyVersion != 3 || e.mfa.factors[alice.ID].KeyVersion != 1 {
		t.Fatal("wrong factor resealed")
	}
	e.sealer.versions = []int{1, 3}
	reseal(1, nil)
	reseal(0, nil)
	e.sealer.versions = []int{3} // the old keys can go now
	res := e.login("alice", goodPassword, LoginMFARequired)
	_, err := e.svc.VerifyChallenge(ctx, res.ChallengeToken, e.nextCode(secret))
	wantErr(t, err, nil)
}

// A key replaced under the same version cannot open the factors that exist: start-up reports
// it, and enrollment closes before a new factor is sealed with the wrong key.
func TestReplacedKeyClosesEnrollment(t *testing.T) {
	e := newMFAEnv(t)
	alice := e.register("alice")
	e.enable("alice")
	f := e.mfa.factors[alice.ID]
	f.SealedSecret = []byte("sealed with another key")
	e.mfa.factors[alice.ID] = f
	_, err := e.svc.ResealFactors(context.Background())
	wantErr(t, err, domain.ErrMFAUnavailable)
	if e.svc.enrollmentOpen() {
		t.Fatal("enrollment still open")
	}

	// An older factor must not be sealed with that key either, whatever the order of the list.
	e = newMFAEnv(t)
	alice, bob := e.register("alice"), e.register("bob")
	e.enable("alice")
	e.sealer.versions = []int{1, 2}
	e.enable("bob")
	f = e.mfa.factors[bob.ID]
	f.SealedSecret = []byte("sealed with another key")
	e.mfa.factors[bob.ID] = f
	n, err := e.svc.ResealFactors(context.Background())
	wantErr(t, err, domain.ErrMFAUnavailable)
	if n != 0 || e.mfa.factors[alice.ID].KeyVersion != 1 {
		t.Fatalf("resealed %d, alice's key %d", n, e.mfa.factors[alice.ID].KeyVersion)
	}
}

// Without the second factor configured in the service, its operations are refused.
func TestWithoutMFA(t *testing.T) {
	ctx := context.Background()
	e := newAuthEnv()
	reg, err := e.svc.Register(ctx, "alice", goodPassword, "")
	wantErr(t, err, nil)
	tok, sess := login(t, e, goodPassword)
	st, err := e.svc.MFAState(ctx, reg.User)
	wantErr(t, err, nil)
	if st != (MFAState{}) {
		t.Fatalf("state = %+v", st)
	}
	_, err = e.svc.VerifyChallenge(ctx, "x", "000000")
	wantErr(t, err, domain.ErrChallengeExpired)
	_, err = e.svc.StartEnrollment(ctx, sess, tok, goodPassword, "")
	wantErr(t, err, domain.ErrEnrollmentClosed)
	_, err = e.svc.ConfirmEnrollment(ctx, sess, tok, "x", "000000")
	wantErr(t, err, domain.ErrEnrollmentClosed)
	_, err = e.svc.SnoozeMFAReminder(ctx, sess)
	wantErr(t, err, domain.ErrEnrollmentClosed)
	wantErr(t, e.svc.DisableMFA(ctx, sess, tok, goodPassword, ""), domain.ErrMFANotEnabled)
	_, err = e.svc.Reauthenticate(ctx, sess, tok, goodPassword, "")
	wantErr(t, err, nil)
	n, err := e.svc.ResealFactors(ctx)
	wantErr(t, err, nil)
	if n != 0 {
		t.Fatalf("resealed %d", n)
	}
}
