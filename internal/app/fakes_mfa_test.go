package app

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/KauaMelchioretto/filebox-backend/internal/domain"
)

// fakeMFA is an in-memory MFARepository. It keeps the reminder in users, as the database does.
type fakeMFA struct {
	users *fakeUsers

	mu       sync.Mutex
	factors  map[string]domain.MFAFactor // by user id
	codes    map[string]map[string]bool  // unused code hashes by factor id
	cutoff   time.Time
	failNext error // returned once by the next write, which changes nothing
	readErr  error
}

func (f *fakeMFA) fail() error {
	err := f.failNext
	f.failNext = nil
	return err
}

func (f *fakeMFA) Factor(_ context.Context, userID string) (domain.MFAFactor, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.readErr != nil {
		return domain.MFAFactor{}, f.readErr
	}
	if x, ok := f.factors[userID]; ok {
		return x, nil
	}
	return domain.MFAFactor{}, domain.ErrNotFound
}

func hashSet(hashes [][]byte) map[string]bool {
	m := map[string]bool{}
	for _, h := range hashes {
		m[string(h)] = true
	}
	return m
}

func (f *fakeMFA) Activate(_ context.Context, x domain.MFAFactor, replaces string, hashes [][]byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.fail(); err != nil {
		return err
	}
	if f.factors[x.UserID].ID != replaces {
		return domain.ErrMFAAlreadyEnabled
	}
	delete(f.codes, replaces)
	f.factors[x.UserID], f.codes[x.ID] = x, hashSet(hashes)
	return f.users.update(x.UserID, func(u *domain.User) { u.MFARemindAfter = time.Time{} })
}

func (f *fakeMFA) AdvanceStep(_ context.Context, userID, factorID string, step int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.fail(); err != nil {
		return err
	}
	x := f.factors[userID]
	if x.ID != factorID || step <= x.LastStep {
		return domain.ErrInvalidCode
	}
	x.LastStep = step
	f.factors[userID] = x
	return nil
}

func (f *fakeMFA) ConsumeRecoveryCode(_ context.Context, userID, factorID string, hash []byte, _ time.Time) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.fail(); err != nil {
		return 0, err
	}
	if f.factors[userID].ID != factorID || !f.codes[factorID][string(hash)] {
		return 0, domain.ErrInvalidCode
	}
	delete(f.codes[factorID], string(hash))
	return len(f.codes[factorID]), nil
}

func (f *fakeMFA) RecoveryCodesLeft(_ context.Context, userID string) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.codes[f.factors[userID].ID]), nil
}

func (f *fakeMFA) ReplaceRecoveryCodes(_ context.Context, userID, factorID string, hashes [][]byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if x, ok := f.factors[userID]; !ok || x.ID != factorID {
		return domain.ErrMFANotEnabled
	}
	f.codes[factorID] = hashSet(hashes)
	return nil
}

func (f *fakeMFA) Disable(_ context.Context, userID, factorID string, remindAfter time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if x, ok := f.factors[userID]; !ok || x.ID != factorID {
		return domain.ErrMFANotEnabled
	}
	delete(f.factors, userID)
	delete(f.codes, factorID)
	return f.users.update(userID, func(u *domain.User) { u.MFARemindAfter = remindAfter })
}

func (f *fakeMFA) SetRemindAfter(_ context.Context, userID string, at time.Time) error {
	return f.users.update(userID, func(u *domain.User) { u.MFARemindAfter = at })
}

func (f *fakeMFA) SignupCutoff(context.Context) (time.Time, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.cutoff, !f.cutoff.IsZero(), f.readErr
}

func (f *fakeMFA) StartSignupCutoff(_ context.Context, at time.Time) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.cutoff.IsZero() {
		return false, nil
	}
	f.cutoff = at
	return true, nil
}

func (f *fakeMFA) FactorsWithOldKey(_ context.Context, current int) ([]domain.MFAFactor, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []domain.MFAFactor
	for _, x := range f.factors {
		if x.KeyVersion != current {
			out = append(out, x)
		}
	}
	return out, nil
}

func (f *fakeMFA) Reseal(_ context.Context, x domain.MFAFactor, sealed []byte, keyVersion int) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if cur := f.factors[x.UserID]; cur.ID == x.ID && bytes.Equal(cur.SealedSecret, x.SealedSecret) {
		cur.SealedSecret, cur.KeyVersion = sealed, keyVersion
		f.factors[x.UserID] = cur
	}
	return nil
}

// cutoffUsers applies the signup cutoff inside the insert, as the database does.
type cutoffUsers struct {
	*fakeUsers
	mfa          *fakeMFA
	beforeInsert func()
}

func (f *cutoffUsers) mark(u domain.User) domain.User {
	if f.beforeInsert != nil {
		f.beforeInsert()
	}
	_, ok, _ := f.mfa.SignupCutoff(context.Background())
	u.MFARequiredAtSignup = u.MFARequiredAtSignup || ok
	return u
}

func (f *cutoffUsers) Create(ctx context.Context, u domain.User) error {
	return f.fakeUsers.Create(ctx, f.mark(u))
}

func (f *cutoffUsers) CreateWithInvite(ctx context.Context, u domain.User, codeHash []byte, now time.Time) error {
	return f.fakeUsers.CreateWithInvite(ctx, f.mark(u), codeHash, now)
}

// fakeMFASealer "encrypts" by prefixing the binding; versions lists the keys it has.
type fakeMFASealer struct{ versions []int }

func (s *fakeMFASealer) Available() bool { return len(s.versions) > 0 }

func (s *fakeMFASealer) CurrentVersion() int {
	v := 0
	for _, x := range s.versions {
		v = max(v, x)
	}
	return v
}

func (s *fakeMFASealer) binding(userID, factorID string, version int) []byte {
	return fmt.Appendf(nil, "%d|%s|%s|", version, userID, factorID)
}

func (s *fakeMFASealer) Seal(userID, factorID string, secret []byte) ([]byte, int, error) {
	if !s.Available() {
		return nil, 0, domain.ErrMFAUnavailable
	}
	v := s.CurrentVersion()
	return append(s.binding(userID, factorID, v), secret...), v, nil
}

func (s *fakeMFASealer) Open(userID, factorID string, version int, sealed []byte) ([]byte, error) {
	for _, v := range s.versions {
		if secret, ok := bytes.CutPrefix(sealed, s.binding(userID, factorID, v)); ok && v == version {
			return bytes.Clone(secret), nil
		}
	}
	return nil, domain.ErrMFAUnavailable
}

// fakeTOTP derives codes from SHA-256 and shows secrets in hex.
type fakeTOTP struct{}

func (fakeTOTP) NewSecret() ([]byte, error) {
	b := make([]byte, 20)
	_, err := rand.Read(b)
	return b, err
}

func fakeCode(secret []byte, step int64) string {
	sum := sha256.Sum256(binary.BigEndian.AppendUint64(bytes.Clone(secret), uint64(step)))
	return fmt.Sprintf("%06d", binary.BigEndian.Uint32(sum[:])%1_000_000)
}

func (fakeTOTP) Match(secret []byte, code string, at time.Time) (int64, bool) {
	now := at.Unix() / 30
	for _, step := range []int64{now, now - 1, now + 1} {
		if fakeCode(secret, step) == code {
			return step, true
		}
	}
	return 0, false
}

func (fakeTOTP) Encode(secret []byte) string { return hex.EncodeToString(secret) }

func (t fakeTOTP) URI(secret []byte, account string) string {
	return "otpauth://totp/Filebox:" + account + "?secret=" + t.Encode(secret)
}

type challengeEntry struct {
	c     domain.Challenge
	fails int
}

// fakeChallenges is a ChallengeStore that, like the real one, wipes the keys it drops. handed
// records the keys it gave away, for tests to check who wiped them.
type fakeChallenges struct {
	clock     Clock
	mu        sync.Mutex
	n         int
	m         map[string]*challengeEntry
	createErr error
	handed    [][]byte
}

func (f *fakeChallenges) Create(c domain.Challenge) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.createErr != nil {
		f.handed = append(f.handed, c.DEK) // still the caller's
		return "", f.createErr
	}
	f.n++
	tok := fmt.Sprintf("challenge-%d", f.n)
	f.m[tok] = &challengeEntry{c: c}
	return tok, nil
}

func (f *fakeChallenges) drop(tok string) {
	clear(f.m[tok].c.DEK)
	delete(f.m, tok)
}

func (f *fakeChallenges) lookup(tok string, purpose domain.ChallengePurpose) (domain.Challenge, error) {
	e := f.m[tok]
	if e == nil || e.c.Purpose != purpose {
		return domain.Challenge{}, domain.ErrChallengeExpired
	}
	if !f.clock.Now().Before(e.c.ExpiresAt) {
		f.drop(tok)
		return domain.Challenge{}, domain.ErrChallengeExpired
	}
	c := e.c
	c.DEK = bytes.Clone(c.DEK)
	f.handed = append(f.handed, c.DEK)
	return c, nil
}

func (f *fakeChallenges) Get(tok string, purpose domain.ChallengePurpose) (domain.Challenge, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.lookup(tok, purpose)
}

func (f *fakeChallenges) Take(tok string, purpose domain.ChallengePurpose) (domain.Challenge, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	c, err := f.lookup(tok, purpose)
	if err == nil {
		f.drop(tok)
	}
	return c, err
}

func (f *fakeChallenges) Fail(tok string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if e := f.m[tok]; e != nil {
		if e.fails++; e.fails >= 5 {
			f.drop(tok)
		}
	}
}

func (f *fakeChallenges) DeleteUser(userID string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for tok, e := range f.m {
		if e.c.UserID == userID {
			f.drop(tok)
			n++
		}
	}
	return n
}

// fakeEnrollments is an EnrollmentStore with one entry per user.
type fakeEnrollments struct {
	clock  Clock
	mu     sync.Mutex
	m      map[string]domain.MFAEnrollment
	fails  map[string]int
	putErr error
	handed [][]byte
}

func (f *fakeEnrollments) Put(e domain.MFAEnrollment) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.putErr != nil {
		f.handed = append(f.handed, e.Secret) // still the caller's
		return f.putErr
	}
	clear(f.m[e.UserID].Secret)
	f.m[e.UserID], f.fails[e.UserID] = e, 0
	return nil
}

func (f *fakeEnrollments) Get(userID, id string) (domain.MFAEnrollment, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	e, ok := f.m[userID]
	if !ok || e.ID != id || !f.clock.Now().Before(e.ExpiresAt) {
		return domain.MFAEnrollment{}, domain.ErrChallengeExpired
	}
	e.Secret = bytes.Clone(e.Secret)
	f.handed = append(f.handed, e.Secret)
	return e, nil
}

func (f *fakeEnrollments) Fail(userID, id string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.m[userID].ID == id {
		if f.fails[userID]++; f.fails[userID] >= 5 {
			clear(f.m[userID].Secret)
			delete(f.m, userID)
		}
	}
}

func (f *fakeEnrollments) DeleteUser(userID string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	e, ok := f.m[userID]
	if !ok {
		return 0
	}
	clear(e.Secret)
	delete(f.m, userID)
	return 1
}

// hookKeys runs onUnwrap after unwrapping: the moment between a verified password and the
// account lock.
type hookKeys struct {
	*fakeKeys
	onUnwrap func()
}

func (k *hookKeys) Unwrap(password, userID string, wrapped []byte) ([]byte, error) {
	dek, err := k.fakeKeys.Unwrap(password, userID, wrapped)
	if k.onUnwrap != nil {
		k.onUnwrap()
	}
	return dek, err
}

// mfaEnv is an authEnv with the second factor open and nothing required.
type mfaEnv struct {
	*authEnv
	t           *testing.T
	mfa         *fakeMFA
	sealer      *fakeMFASealer
	challenges  *fakeChallenges
	enrollments *fakeEnrollments
	tickets     *fakeTickets
	hook        *hookKeys
	repo        *cutoffUsers
}

func newMFAEnv(t *testing.T) *mfaEnv {
	e := &mfaEnv{authEnv: newAuthEnv(), t: t}
	e.mfa = &fakeMFA{users: e.users, factors: map[string]domain.MFAFactor{}, codes: map[string]map[string]bool{}}
	e.sealer = &fakeMFASealer{versions: []int{1}}
	e.repo = &cutoffUsers{fakeUsers: e.users, mfa: e.mfa}
	e.hook = &hookKeys{fakeKeys: e.keys}
	e.svc.Users, e.svc.Keys = e.repo, e.hook
	e.svc.MFA, e.svc.Sealer, e.svc.TOTP = e.mfa, e.sealer, fakeTOTP{}
	e.svc.Config.MFAEnrollment = true
	e.restart()
	return e
}

// restart loses everything kept in memory, as a new process does.
func (e *mfaEnv) restart() {
	e.sessions, e.tickets = newFakeSessions(), newFakeTickets()
	e.challenges = &fakeChallenges{clock: e.clock, m: map[string]*challengeEntry{}}
	e.enrollments = &fakeEnrollments{clock: e.clock, m: map[string]domain.MFAEnrollment{}, fails: map[string]int{}}
	old := e.svc
	e.svc = &AuthService{
		Users: old.Users, Hasher: old.Hasher, Keys: old.Keys, Clock: old.Clock, Config: old.Config,
		MFA: old.MFA, Sealer: old.Sealer, TOTP: old.TOTP,
		Sessions: e.sessions, Challenges: e.challenges, Enrollments: e.enrollments, Locks: &AccountLocks{},
		Revoker: &Revoker{Sessions: e.sessions, Challenges: e.challenges, Enrollments: e.enrollments, Tickets: e.tickets},
	}
}

func (e *mfaEnv) register(nick string) Registration {
	e.t.Helper()
	reg, err := e.svc.Register(context.Background(), nick, goodPassword, "")
	wantErr(e.t, err, nil)
	return reg
}

// login expects status from a login of nick with password.
func (e *mfaEnv) login(nick, password string, status LoginStatus) LoginResult {
	e.t.Helper()
	res, err := e.svc.Login(context.Background(), nick, password)
	wantErr(e.t, err, nil)
	full := status == LoginAuthenticated
	if res.Status != status || (res.Token != "") != full || (res.ChallengeToken != "") == full {
		e.t.Fatalf("login = %+v, want status %s", res, status)
	}
	return res
}

func (e *mfaEnv) session(token string) domain.Session {
	e.t.Helper()
	sess, err := e.svc.Authenticate(context.Background(), token)
	wantErr(e.t, err, nil)
	return sess
}

// code is what an authenticator holding secret (as shown to the user) displays now.
func (e *mfaEnv) code(secret string) string {
	e.t.Helper()
	b, err := hex.DecodeString(secret)
	wantErr(e.t, err, nil)
	return fakeCode(b, e.clock.Now().Unix()/30)
}

// nextCode moves to the next interval first, so the code was not used yet.
func (e *mfaEnv) nextCode(secret string) string {
	e.t.Helper()
	e.clock.Advance(30 * time.Second)
	return e.code(secret)
}

// wrongCode is well formed and does not match secret now.
func (e *mfaEnv) wrongCode(secret string) string {
	b, _ := hex.DecodeString(secret)
	for i := 0; ; i++ {
		c := fmt.Sprintf("%06d", i)
		if _, ok := (fakeTOTP{}).Match(b, c, e.clock.Now()); !ok {
			return c
		}
	}
}

// enable signs nick in and activates a factor; it returns the new session and its secret.
func (e *mfaEnv) enable(nick string) (ActivatedMFA, string) {
	e.t.Helper()
	ctx := context.Background()
	tok := e.login(nick, goodPassword, LoginAuthenticated).Token
	setup, err := e.svc.StartEnrollment(ctx, e.session(tok), tok, goodPassword, "")
	wantErr(e.t, err, nil)
	act, err := e.svc.ConfirmEnrollment(ctx, e.session(tok), tok, setup.ID, e.code(setup.Secret))
	wantErr(e.t, err, nil)
	return act, setup.Secret
}

// setStatus changes the state of an account the way administration does.
func (e *mfaEnv) setStatus(userID string, st domain.UserStatus) {
	e.t.Helper()
	defer e.svc.Locks.Lock(userID)()
	if err := e.users.update(userID, func(u *domain.User) { u.Status = st }); err != nil {
		e.t.Errorf("set status: %v", err)
	}
	if st != domain.UserActive {
		e.svc.Revoker.All(userID)
	}
}

func (e *mfaEnv) sessionCount() int {
	e.sessions.mu.Lock()
	defer e.sessions.mu.Unlock()
	return len(e.sessions.m)
}

// checkWiped fails unless every key and secret the stores handed out was wiped. Keys that a
// session took over are its own from then on.
func (e *mfaEnv) checkWiped() {
	e.t.Helper()
	owned := map[*byte]bool{}
	for _, s := range e.sessions.m {
		owned[&s.DEK[0]] = true
	}
	for _, list := range [][][]byte{e.challenges.handed, e.enrollments.handed} {
		for _, b := range list {
			if !owned[&b[0]] && !bytes.Equal(b, make([]byte, len(b))) {
				e.t.Fatal("a key or secret was left in memory")
			}
		}
	}
}
