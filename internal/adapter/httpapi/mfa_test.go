package httpapi_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base32"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"

	"github.com/KauaMelchioretto/filebox-backend/internal/adapter/blobstore"
	"github.com/KauaMelchioretto/filebox-backend/internal/adapter/compress"
	"github.com/KauaMelchioretto/filebox-backend/internal/adapter/crypto"
	"github.com/KauaMelchioretto/filebox-backend/internal/adapter/httpapi"
	"github.com/KauaMelchioretto/filebox-backend/internal/adapter/memstore"
	"github.com/KauaMelchioretto/filebox-backend/internal/adapter/sqlite"
	"github.com/KauaMelchioretto/filebox-backend/internal/app"
	"github.com/KauaMelchioretto/filebox-backend/internal/domain"
)

// The fakes below stand in for the second factor adapters, which have their own tests; users,
// documents, blobs, sessions and passwords are the real ones.

type testClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *testClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// accountUsers adds the account columns to the stored users.
type accountUsers struct {
	*sqlite.UserRepo
	mu    sync.Mutex
	extra map[string]domain.User // Status, MFARequiredAtSignup and MFARemindAfter by id
}

func (r *accountUsers) set(id string, fn func(*domain.User)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	u := r.extra[id]
	fn(&u)
	r.extra[id] = u
}

func (r *accountUsers) fill(u domain.User, err error) (domain.User, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	x := r.extra[u.ID]
	u.Status, u.MFARequiredAtSignup, u.MFARemindAfter = x.Status, x.MFARequiredAtSignup, x.MFARemindAfter
	return u, err
}

func (r *accountUsers) CreateWithInvite(ctx context.Context, u domain.User, hash []byte, now time.Time) error {
	r.set(u.ID, func(x *domain.User) { x.MFARequiredAtSignup = u.MFARequiredAtSignup })
	return r.UserRepo.CreateWithInvite(ctx, u, hash, now)
}

func (r *accountUsers) GetByNickname(ctx context.Context, nick string) (domain.User, error) {
	return r.fill(r.UserRepo.GetByNickname(ctx, nick))
}

func (r *accountUsers) GetByID(ctx context.Context, id string) (domain.User, error) {
	return r.fill(r.UserRepo.GetByID(ctx, id))
}

// memMFA implements app.MFARepository. The embedded nil interface panics on what HTTP never uses.
type memMFA struct {
	app.MFARepository
	users       *accountUsers
	mu          sync.Mutex
	factors     map[string]domain.MFAFactor
	codes       map[string]map[string]bool // by user id
	cutoff      bool
	activateErr error
}

func (m *memMFA) Factor(_ context.Context, userID string) (domain.MFAFactor, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if f, ok := m.factors[userID]; ok {
		return f, nil
	}
	return domain.MFAFactor{}, domain.ErrNotFound
}

func (m *memMFA) setCodes(userID string, hashes [][]byte) {
	m.codes[userID] = map[string]bool{}
	for _, h := range hashes {
		m.codes[userID][string(h)] = true
	}
}

func (m *memMFA) Activate(_ context.Context, f domain.MFAFactor, replaces string, hashes [][]byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.activateErr != nil {
		return m.activateErr
	}
	if m.factors[f.UserID].ID != replaces {
		return domain.ErrMFAAlreadyEnabled
	}
	m.factors[f.UserID] = f
	m.setCodes(f.UserID, hashes)
	return nil
}

func (m *memMFA) AdvanceStep(_ context.Context, userID, _ string, step int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	f := m.factors[userID]
	if step <= f.LastStep {
		return domain.ErrInvalidCode
	}
	f.LastStep = step
	m.factors[userID] = f
	return nil
}

func (m *memMFA) ConsumeRecoveryCode(_ context.Context, userID, _ string, hash []byte, _ time.Time) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.codes[userID][string(hash)] {
		return 0, domain.ErrInvalidCode
	}
	delete(m.codes[userID], string(hash))
	return len(m.codes[userID]), nil
}

func (m *memMFA) RecoveryCodesLeft(_ context.Context, userID string) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.codes[userID]), nil
}

func (m *memMFA) ReplaceRecoveryCodes(_ context.Context, userID, _ string, hashes [][]byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.setCodes(userID, hashes)
	return nil
}

func (m *memMFA) Disable(_ context.Context, userID, _ string, remindAfter time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.factors, userID)
	delete(m.codes, userID)
	return m.SetRemindAfter(context.Background(), userID, remindAfter)
}

func (m *memMFA) SetRemindAfter(_ context.Context, userID string, at time.Time) error {
	m.users.set(userID, func(u *domain.User) { u.MFARemindAfter = at })
	return nil
}

func (m *memMFA) SignupCutoff(context.Context) (time.Time, bool, error) {
	return time.Time{}, m.cutoff, nil
}

// plainSealer stores the secret as it is; off simulates a missing server key.
type plainSealer struct{ off bool }

func (s *plainSealer) Available() bool     { return !s.off }
func (s *plainSealer) CurrentVersion() int { return 1 }
func (s *plainSealer) Seal(_, _ string, secret []byte) ([]byte, int, error) {
	return bytes.Clone(secret), 1, nil
}
func (s *plainSealer) Open(_, _ string, _ int, sealed []byte) ([]byte, error) {
	if s.off {
		return nil, domain.ErrMFAUnavailable
	}
	return bytes.Clone(sealed), nil
}

type libTOTP struct{}

func (libTOTP) NewSecret() ([]byte, error) {
	b := make([]byte, 20)
	_, err := rand.Read(b)
	return b, err
}

func (libTOTP) Encode(b []byte) string {
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b)
}

func (t libTOTP) URI(b []byte, account string) string {
	return "otpauth://totp/Filebox:" + account + "?secret=" + t.Encode(b) + "&issuer=Filebox"
}

func (t libTOTP) Match(b []byte, code string, at time.Time) (int64, bool) {
	for _, d := range []time.Duration{0, -30 * time.Second, 30 * time.Second} {
		if c, err := totp.GenerateCode(t.Encode(b), at.Add(d)); err == nil && c == code {
			return at.Add(d).Unix() / 30, true
		}
	}
	return 0, false
}

type memChallenges struct {
	clock app.Clock
	mu    sync.Mutex
	m     map[string]domain.Challenge
	fails map[string]int
}

func (s *memChallenges) Create(c domain.Challenge) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	tok := rand.Text()
	s.m[tok] = c
	return tok, nil
}

func (s *memChallenges) Get(tok string, p domain.ChallengePurpose) (domain.Challenge, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.m[tok]
	if !ok || c.Purpose != p || !s.clock.Now().Before(c.ExpiresAt) {
		return domain.Challenge{}, domain.ErrChallengeExpired
	}
	c.DEK = bytes.Clone(c.DEK)
	return c, nil
}

func (s *memChallenges) Take(tok string, p domain.ChallengePurpose) (domain.Challenge, error) {
	c, err := s.Get(tok, p)
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.m, tok)
	return c, err
}

func (s *memChallenges) Fail(tok string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fails[tok]++; s.fails[tok] >= 5 {
		delete(s.m, tok)
	}
}

func (s *memChallenges) DeleteUser(userID string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := len(s.m)
	for tok, c := range s.m {
		if c.UserID == userID {
			clear(c.DEK)
			delete(s.m, tok)
		}
	}
	return n - len(s.m)
}

type memEnrollments struct {
	mu sync.Mutex
	m  map[string]domain.MFAEnrollment
}

func (s *memEnrollments) Put(e domain.MFAEnrollment) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[e.UserID] = e
	return nil
}

func (s *memEnrollments) Get(userID, id string) (domain.MFAEnrollment, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.m[userID]
	if !ok || e.ID != id {
		return domain.MFAEnrollment{}, domain.ErrChallengeExpired
	}
	e.Secret = bytes.Clone(e.Secret)
	return e, nil
}

func (s *memEnrollments) Fail(string, string) {}

func (s *memEnrollments) DeleteUser(userID string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.m, userID)
	return 0
}

type mfaServer struct {
	client
	clock  *testClock
	users  *accountUsers
	mfa    *memMFA
	sealer *plainSealer
	auth   *app.AuthService
	log    *bytes.Buffer // written before each response ends
	seen   []string      // secrets that must never be logged
}

func newMFAServer(t *testing.T) *mfaServer {
	t.Helper()
	dir := t.TempDir()
	db, err := sqlite.Open(t.Context(), filepath.Join(dir, "filebox.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	blobs, err := blobstore.New(filepath.Join(dir, "store"))
	if err != nil {
		t.Fatal(err)
	}
	s := &mfaServer{
		clock:  &testClock{t: time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)},
		users:  &accountUsers{UserRepo: sqlite.NewUserRepo(db), extra: map[string]domain.User{}},
		sealer: &plainSealer{},
		log:    &bytes.Buffer{},
	}
	s.mfa = &memMFA{users: s.users, factors: map[string]domain.MFAFactor{}, codes: map[string]map[string]bool{}}
	params := crypto.Argon2Params{MemoryKiB: 64, Time: 1, Threads: 1}
	limits := app.Limits{ChunkSize: 16, UploadTTL: time.Minute, TicketTTL: time.Minute, DefaultMaxDocuments: 10}
	docsRepo := sqlite.NewDocumentRepo(db)
	tickets := memstore.NewTicketStore(s.clock)
	docs := &app.DocumentService{
		Docs: docsRepo, Blobs: blobs, Sealer: crypto.NewSealer(), Compressor: compress.New(compress.Options{}),
		Tickets: tickets, Clock: s.clock, Limits: limits, Users: s.users,
	}
	uploads := &app.UploadService{Documents: docs, Clock: s.clock, Limits: limits}
	revoker := &app.Revoker{
		Sessions:    memstore.NewSessionStore(s.clock, 24*time.Hour),
		Challenges:  &memChallenges{clock: s.clock, m: map[string]domain.Challenge{}, fails: map[string]int{}},
		Enrollments: &memEnrollments{m: map[string]domain.MFAEnrollment{}},
		Tickets:     tickets,
		Uploads:     uploads,
	}
	s.auth = &app.AuthService{
		Users: s.users, Hasher: crypto.NewPasswordHasher(params), Keys: crypto.NewKeyManager(params),
		Sessions: revoker.Sessions, Clock: s.clock,
		Config: app.AuthConfig{
			SessionMaxAge: 24 * time.Hour, MaxFailures: 5, LockoutBase: time.Minute, LockoutMax: 15 * time.Minute,
			MFAEnrollment: true, MFAReminders: true,
		},
		MFA: s.mfa, Sealer: s.sealer, TOTP: libTOTP{},
		Challenges: revoker.Challenges, Enrollments: revoker.Enrollments, Locks: &app.AccountLocks{}, Revoker: revoker,
	}
	if err := s.auth.EnsureAdmin(t.Context(), adminNick, adminPassword); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(httpapi.NewHandler(httpapi.Deps{
		Auth: s.auth, Docs: docs, Uploads: uploads,
		Admin:  &app.AdminService{Users: s.users, Invites: sqlite.NewInviteRepo(db), Docs: docsRepo, Clock: s.clock},
		Logger: slog.New(slog.NewTextHandler(s.log, &slog.HandlerOptions{Level: slog.LevelDebug})),
	}))
	t.Cleanup(srv.Close)
	s.client = client{t: t, base: srv.URL}
	return s
}

type body = map[string]any

// post sends in and expects status; it returns the decoded answer.
func (s *mfaServer) post(path, token string, in body, status int) body {
	s.t.Helper()
	b, _ := json.Marshal(in)
	resp, raw := s.do("POST", path, token, bytes.NewReader(b), nil)
	if resp.StatusCode != status {
		s.t.Fatalf("POST %s: %d, want %d: %s", path, resp.StatusCode, status, raw)
	}
	out := body{}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &out); err != nil {
			s.t.Fatalf("POST %s: %v", path, err)
		}
		if got := resp.Header.Get("Cache-Control"); got != "no-store" {
			s.t.Fatalf("POST %s: Cache-Control %q", path, got)
		}
	}
	for _, k := range []string{"password", "code", "challenge_token"} {
		if v, _ := in[k].(string); len(v) > 5 {
			s.seen = append(s.seen, v)
		}
	}
	for _, k := range []string{"access_token", "challenge_token", "secret", "recovery_key"} {
		if v, _ := out[k].(string); v != "" {
			s.seen = append(s.seen, v)
		}
	}
	return out
}

func (s *mfaServer) problem(path, token string, in body, status int, code string) {
	s.t.Helper()
	if got := s.post(path, token, in, status)["code"]; got != code {
		s.t.Fatalf("POST %s: code %v, want %s", path, got, code)
	}
}

func wantKeys(t *testing.T, b body, keys ...string) {
	t.Helper()
	if len(b) != len(keys) {
		t.Fatalf("answer %v, want exactly %v", b, keys)
	}
	for _, k := range keys {
		if _, ok := b[k]; !ok {
			t.Fatalf("answer %v has no %q", b, k)
		}
	}
}

func (s *mfaServer) state(token string) body {
	s.t.Helper()
	var me struct {
		MFA body `json:"mfa"`
	}
	s.json("GET", "/v1/me", token, nil, 200, &me)
	wantKeys(s.t, me.MFA, "available", "enabled", "required", "can_disable", "reminder_due", "confirmed_at", "recovery_codes_remaining")
	return me.MFA
}

const mfaPassword = "correct horse"

func creds(nick string) body { return body{"nickname": nick, "password": mfaPassword} }

func (s *mfaServer) registerUser(nick string, status string) body {
	s.t.Helper()
	admin := s.post("/v1/auth/login", "", body{"nickname": adminNick, "password": adminPassword}, 200)["access_token"].(string)
	code := s.post("/v1/admin/invites", admin, body{}, 201)["code"]
	out := s.post("/v1/auth/register", "", body{"nickname": nick, "password": mfaPassword, "invite_code": code}, 201)
	if out["status"] != status {
		s.t.Fatalf("register = %v, want status %s", out, status)
	}
	return out
}

func (s *mfaServer) codeNow(secret any) string {
	s.t.Helper()
	c, err := totp.GenerateCode(secret.(string), s.clock.Now())
	if err != nil {
		s.t.Fatal(err)
	}
	return c
}

func (s *mfaServer) nextCode(secret any) string {
	s.clock.advance(30 * time.Second)
	return s.codeNow(secret)
}

// wrongCode is a well formed code that secret does not accept now.
func (s *mfaServer) wrongCode(secret any) string {
	b, _ := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret.(string))
	for i := 0; ; i++ {
		c := fmt.Sprintf("%06d", i)
		if _, ok := (libTOTP{}).Match(b, c, s.clock.Now()); !ok {
			return c
		}
	}
}

// enableOptional activates a factor from a session and returns the new token, secret and codes.
func (s *mfaServer) enableOptional(token string) (string, any, []any) {
	s.t.Helper()
	setup := s.post("/v1/auth/mfa/enroll/start", token, body{"password": mfaPassword}, 200)
	act := s.post("/v1/auth/mfa/enroll/confirm", token, body{"enrollment_id": setup["enrollment_id"], "code": s.codeNow(setup["secret"])}, 200)
	return act["access_token"].(string), setup["secret"], act["recovery_codes"].([]any)
}

func (s *mfaServer) checkLog() {
	s.t.Helper()
	logged := s.log.String()
	for _, v := range s.seen {
		if strings.Contains(logged, v) {
			s.t.Fatalf("a secret of this test reached the log")
		}
	}
}

// Every route that needs a session.
var sessionRoutes = []string{
	"POST /v1/auth/logout", "POST /v1/auth/reauthenticate", "GET /v1/me", "POST /v1/me/password", "POST /v1/me/recovery-key",
	"POST /v1/me/mfa/reminder/snooze", "POST /v1/me/mfa/recovery-codes/regenerate", "POST /v1/me/mfa/disable",
	"POST /v1/auth/mfa/enroll/start", "POST /v1/auth/mfa/enroll/confirm",
	"GET /v1/documents", "POST /v1/documents?name=a.txt", "GET /v1/documents/{id}", "DELETE /v1/documents/{id}",
	"GET /v1/documents/{id}/content", "POST /v1/documents/{id}/download-ticket", "GET /v1/documents/{id}/conversions",
	"POST /v1/documents/{id}/conversions", "GET /v1/conversions/{id}", "GET /v1/convert/formats", "POST /v1/convert",
	"POST /v1/uploads", "GET /v1/uploads/{id}", "DELETE /v1/uploads/{id}", "PUT /v1/uploads/{id}/chunks/0", "POST /v1/uploads/{id}/complete",
	"POST /v1/admin/invites", "GET /v1/admin/invites", "DELETE /v1/admin/invites/{id}", "GET /v1/admin/users", "PATCH /v1/admin/users/{id}",
}

func (s *mfaServer) wantNoAccess(token string) {
	s.t.Helper()
	for _, route := range sessionRoutes {
		method, path, _ := strings.Cut(route, " ")
		resp, raw := s.do(method, strings.ReplaceAll(path, "{id}", domain.NewID()), token, strings.NewReader("{}"), nil)
		if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(string(raw), `"unauthorized"`) {
			s.t.Fatalf("%s with a challenge as Bearer: %d %s", route, resp.StatusCode, raw)
		}
	}
}

// T03, T07, T11: a new account that must enroll, from the registration to the next login.
func TestRequiredEnrollmentHTTP(t *testing.T) {
	s := newMFAServer(t)
	s.mfa.cutoff = true
	reg := s.registerUser("alice", "enrollment_required")
	wantKeys(t, reg, "id", "nickname", "role", "created_at", "recovery_key", "status", "challenge_token", "expires_in")
	if reg["expires_in"] != 600.0 {
		t.Fatalf("expires_in = %v", reg["expires_in"])
	}
	s.wantNoAccess(reg["challenge_token"].(string))

	// The registration was abandoned; the login resumes it.
	res := s.post("/v1/auth/login", "", creds("alice"), 200)
	wantKeys(t, res, "status", "challenge_token", "expires_in")
	if res["status"] != "enrollment_required" {
		t.Fatalf("login = %v", res)
	}
	ch := res["challenge_token"]
	s.problem("/v1/auth/mfa/verify", "", body{"challenge_token": ch, "code": "000000"}, 410, "challenge_expired")
	// With a challenge the session is ignored, valid or not.
	setup := s.post("/v1/auth/mfa/enroll/start", "not-a-session", body{"challenge_token": ch}, 200)
	wantKeys(t, setup, "enrollment_id", "secret", "otpauth_uri", "issuer", "account", "expires_in")
	if setup["issuer"] != "Filebox" || setup["account"] != "alice" {
		t.Fatalf("setup = %v", setup)
	}
	confirm := body{"challenge_token": ch, "enrollment_id": setup["enrollment_id"], "code": s.wrongCode(setup["secret"])}
	s.problem("/v1/auth/mfa/enroll/confirm", "", confirm, 422, "invalid_code")
	confirm["code"] = s.codeNow(setup["secret"])

	// T13: the factor cannot be stored: no session, and the same request works afterwards.
	s.mfa.activateErr = errors.New("disk full")
	s.problem("/v1/auth/mfa/enroll/confirm", "", confirm, 500, "internal")
	s.mfa.activateErr = nil
	act := s.post("/v1/auth/mfa/enroll/confirm", "", confirm, 200)
	wantKeys(t, act, "status", "access_token", "token_type", "expires_at", "recovery_codes")
	if act["status"] != "authenticated" || len(act["recovery_codes"].([]any)) != 10 {
		t.Fatalf("confirm = %v", act)
	}
	s.problem("/v1/auth/mfa/enroll/confirm", "", confirm, 410, "challenge_expired") // as after a lost answer
	tok := act["access_token"].(string)
	if st := s.state(tok); st["enabled"] != true || st["required"] != true || st["can_disable"] != false || st["recovery_codes_remaining"] != 10.0 {
		t.Fatalf("mfa = %v", st)
	}
	s.problem("/v1/me/mfa/disable", tok, body{"password": mfaPassword, "code": s.nextCode(setup["secret"])}, 403, "mfa_required_by_policy")

	resp, raw := s.do("POST", "/v1/documents?name=a.txt", tok, strings.NewReader("the original bytes"), nil)
	var doc struct{ ID string }
	if err := json.Unmarshal(raw, &doc); err != nil || resp.StatusCode != 201 {
		t.Fatalf("upload: %d %s", resp.StatusCode, raw)
	}

	// Forgotten password: the recovery keeps the documents, the factor and the policy.
	s.post("/v1/auth/recover", "", body{"nickname": "alice", "recovery_key": reg["recovery_key"], "new_password": "another horse"}, 200)
	s.json("GET", "/v1/me", tok, nil, 401, nil)
	res = s.post("/v1/auth/login", "", body{"nickname": "alice", "password": "another horse"}, 200)
	wantKeys(t, res, "status", "challenge_token", "expires_in")
	if res["status"] != "mfa_required" || res["expires_in"] != 300.0 {
		t.Fatalf("login = %v", res)
	}
	s.wantNoAccess(res["challenge_token"].(string))
	s.problem("/v1/auth/mfa/enroll/start", "", body{"challenge_token": res["challenge_token"]}, 410, "challenge_expired")
	in := s.post("/v1/auth/mfa/verify", "", body{"challenge_token": res["challenge_token"], "code": s.codeNow(setup["secret"])}, 200)
	wantKeys(t, in, "status", "access_token", "token_type", "expires_at", "recovery_code_used")
	resp, raw = s.do("GET", "/v1/documents/"+doc.ID+"/content", in["access_token"].(string), nil, nil)
	if resp.StatusCode != 200 || string(raw) != "the original bytes" {
		t.Fatalf("download: %d %q", resp.StatusCode, raw)
	}
	s.checkLog()
}

// T06, T12: an optional factor through a session.
func TestOptionalFactorHTTP(t *testing.T) {
	s := newMFAServer(t)
	wantKeys(t, s.registerUser("alice", "registered"), "id", "nickname", "role", "created_at", "recovery_key", "status")
	res := s.post("/v1/auth/login", "", creds("alice"), 200)
	wantKeys(t, res, "status", "access_token", "token_type", "expires_at")
	tok := res["access_token"].(string)
	if st := s.state(tok); st["available"] != true || st["enabled"] != false || st["reminder_due"] != true || st["confirmed_at"] != nil || st["recovery_codes_remaining"] != nil {
		t.Fatalf("mfa = %v", st)
	}
	wantKeys(t, s.post("/v1/me/mfa/reminder/snooze", tok, nil, 200), "remind_after")
	if s.state(tok)["reminder_due"] != false {
		t.Fatal("reminder still due")
	}
	s.problem("/v1/me/mfa/disable", tok, body{"password": mfaPassword}, 409, "mfa_not_enabled")

	s.problem("/v1/auth/mfa/enroll/start", "", body{"password": mfaPassword}, 401, "unauthorized")
	s.problem("/v1/auth/mfa/enroll/start", tok, body{}, 400, "invalid_request")
	s.problem("/v1/auth/mfa/enroll/start", tok, body{"password": "wrong password"}, 401, "invalid_credentials")
	s.problem("/v1/auth/mfa/enroll/confirm", tok, body{"code": "000000"}, 400, "invalid_request")
	s.problem("/v1/auth/mfa/enroll/confirm", tok, body{"enrollment_id": domain.NewID()}, 400, "invalid_request")
	s.problem("/v1/auth/mfa/enroll/confirm", tok, body{"enrollment_id": domain.NewID(), "code": "000000"}, 410, "challenge_expired")
	tokNew, secret, codes := s.enableOptional(tok)
	s.json("GET", "/v1/me", tok, nil, 401, nil)
	tok = tokNew

	// Everything sensitive asks for the code.
	for path, in := range map[string]body{
		"/v1/auth/reauthenticate":              {"password": mfaPassword},
		"/v1/auth/mfa/enroll/start":            {"password": mfaPassword},
		"/v1/me/recovery-key":                  {"password": mfaPassword},
		"/v1/me/password":                      {"current_password": mfaPassword, "new_password": "another horse"},
		"/v1/me/mfa/recovery-codes/regenerate": {"password": mfaPassword},
		"/v1/me/mfa/disable":                   {"password": mfaPassword},
	} {
		s.problem(path, tok, in, 403, "mfa_code_required")
	}
	wantKeys(t, s.post("/v1/auth/reauthenticate", tok, body{"password": mfaPassword, "code": s.nextCode(secret)}, 200), "valid_until")
	s.post("/v1/me/recovery-key", tok, body{"password": mfaPassword, "code": s.nextCode(secret)}, 201)
	s.post("/v1/me/password", tok, body{"current_password": mfaPassword, "new_password": "another horse", "code": s.nextCode(secret)}, 204)
	s.post("/v1/me/password", tok, body{"current_password": "another horse", "new_password": mfaPassword, "code": s.nextCode(secret)}, 204)

	// A lost phone: the recovery code signs in and then replaces the authenticator.
	ch := s.post("/v1/auth/login", "", creds("alice"), 200)["challenge_token"]
	s.problem("/v1/auth/mfa/verify", "", body{"code": codes[0]}, 400, "invalid_request")
	s.problem("/v1/auth/mfa/verify", "", body{"challenge_token": ch}, 400, "invalid_request")
	in := s.post("/v1/auth/mfa/verify", "", body{"challenge_token": ch, "code": codes[0]}, 200)
	if in["recovery_code_used"] != true || in["recovery_codes_remaining"] != 9.0 {
		t.Fatalf("verify = %v", in)
	}
	tok, secret, _ = s.enableOptional(in["access_token"].(string))

	fresh := s.post("/v1/me/mfa/recovery-codes/regenerate", tok, body{"password": mfaPassword, "code": s.nextCode(secret)}, 201)
	if wantKeys(t, fresh, "recovery_codes"); len(fresh["recovery_codes"].([]any)) != 10 {
		t.Fatalf("regenerate = %v", fresh)
	}
	s.problem("/v1/me/mfa/disable", tok, body{"password": mfaPassword, "code": codes[1]}, 422, "invalid_code")
	s.post("/v1/me/mfa/disable", tok, body{"password": mfaPassword, "code": fresh["recovery_codes"].([]any)[0]}, 204)
	if st := s.state(tok); st["enabled"] != false || st["reminder_due"] != false {
		t.Fatalf("mfa = %v", st)
	}
	s.checkLog()
}

// T10, T13: limits, a missing server key, closed enrollment and an inactive account.
func TestMFARefusalsHTTP(t *testing.T) {
	s := newMFAServer(t)
	reg := s.registerUser("alice", "registered")
	tok := s.post("/v1/auth/login", "", creds("alice"), 200)["access_token"].(string)
	_, secret, _ := s.enableOptional(tok)
	login := func() any { return s.post("/v1/auth/login", "", creds("alice"), 200)["challenge_token"] }

	ch := login()
	for range 5 {
		s.problem("/v1/auth/mfa/verify", "", body{"challenge_token": ch, "code": s.wrongCode(secret)}, 422, "invalid_code")
	}
	s.problem("/v1/auth/mfa/verify", "", body{"challenge_token": ch, "code": s.codeNow(secret)}, 410, "challenge_expired")
	b, _ := json.Marshal(body{"challenge_token": login(), "code": s.nextCode(secret)})
	resp, raw := s.do("POST", "/v1/auth/mfa/verify", "", bytes.NewReader(b), nil)
	if resp.StatusCode != 429 || resp.Header.Get("Retry-After") != "30" || !strings.Contains(string(raw), "too_many_attempts") {
		t.Fatalf("locked: %d, Retry-After %q, %s", resp.StatusCode, resp.Header.Get("Retry-After"), raw)
	}

	s.sealer.off = true
	s.problem("/v1/auth/login", "", creds("alice"), 503, "mfa_unavailable")
	s.sealer.off = false

	admin := s.post("/v1/auth/login", "", body{"nickname": adminNick, "password": adminPassword}, 200)["access_token"].(string)
	invite := s.post("/v1/admin/invites", admin, body{}, 201)["code"]
	s.auth.Config.MFAEnrollment = false
	s.problem("/v1/auth/mfa/enroll/start", admin, body{"password": adminPassword}, 503, "enrollment_unavailable")
	s.mfa.cutoff = true
	bob := body{"nickname": "bob", "password": mfaPassword, "invite_code": invite}
	s.problem("/v1/auth/register", "", bob, 503, "enrollment_unavailable")
	s.auth.Config.MFAEnrollment = true
	s.post("/v1/auth/register", "", bob, 201) // the invite was not used

	s.users.set(reg["id"].(string), func(u *domain.User) { u.Status = domain.UserInactive })
	s.problem("/v1/auth/login", "", body{"nickname": "alice", "password": "wrong password"}, 401, "invalid_credentials")
	s.problem("/v1/auth/login", "", creds("alice"), 403, "account_inactive")
	s.checkLog()
}
