package httpapi_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	otp "github.com/pquerna/otp/totp"

	"github.com/KauaMelchioretto/filebox-backend/internal/adapter/blobstore"
	"github.com/KauaMelchioretto/filebox-backend/internal/adapter/compress"
	"github.com/KauaMelchioretto/filebox-backend/internal/adapter/crypto"
	"github.com/KauaMelchioretto/filebox-backend/internal/adapter/httpapi"
	"github.com/KauaMelchioretto/filebox-backend/internal/adapter/memstore"
	"github.com/KauaMelchioretto/filebox-backend/internal/adapter/sqlite"
	"github.com/KauaMelchioretto/filebox-backend/internal/adapter/totp"
	"github.com/KauaMelchioretto/filebox-backend/internal/app"
	"github.com/KauaMelchioretto/filebox-backend/internal/domain"
)

// testDisk is the real store with failures and a pause that tests control. It outlives a
// restart of the server, as a disk does.
type testDisk struct {
	mu     sync.Mutex
	broken map[string]bool // blobs that cannot be deleted
	// commits, when set, receives the id of each blob right after it is published, and the
	// writer goes on only after resume is closed.
	commits chan string
	resume  chan struct{}
	over    <-chan struct{} // closed when the test ends, so that a failure does not hang
}

func (d *testDisk) breakBlobs(ids ...string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.broken = map[string]bool{}
	for _, id := range ids {
		d.broken[id] = true
	}
}

// pause makes the next publications wait; the ids of their blobs arrive in commits.
func (d *testDisk) pause() (commits <-chan string, resume func()) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.commits, d.resume = make(chan string, 1), make(chan struct{})
	return d.commits, func() { close(d.resume) }
}

type testBlobs struct {
	*blobstore.Store
	disk *testDisk
}

func (b testBlobs) Delete(ctx context.Context, id string) error {
	b.disk.mu.Lock()
	broken := b.disk.broken[id]
	b.disk.mu.Unlock()
	if broken {
		return &fs.PathError{Op: "remove", Path: id, Err: errors.New("input/output error")}
	}
	return b.Store.Delete(ctx, id)
}

func (b testBlobs) Create(ctx context.Context, id string) (app.BlobWriter, error) {
	w, err := b.Store.Create(ctx, id)
	return pausedWriter{w, id, b.disk}, err
}

type pausedWriter struct {
	app.BlobWriter
	id   string
	disk *testDisk
}

func (w pausedWriter) Commit() error {
	if err := w.BlobWriter.Commit(); err != nil {
		return err
	}
	w.disk.mu.Lock()
	commits, resume := w.disk.commits, w.disk.resume
	w.disk.mu.Unlock()
	if commits == nil {
		return nil
	}
	commits <- w.id
	select {
	case <-resume:
	case <-w.disk.over:
	}
	return nil
}

// pausedEngine converts anything to a fixed text once release is closed or the test ends.
type pausedEngine struct {
	started, release chan struct{}
	over             <-chan struct{}
}

func (pausedEngine) Supports(string) bool { return true }
func (pausedEngine) Sheets(context.Context, []byte) ([]app.Worksheet, error) {
	return nil, domain.ErrInvalidInput
}

func (e pausedEngine) Convert(_ context.Context, _ string, _ []byte, _ *int, dst io.Writer) ([]string, error) {
	e.started <- struct{}{}
	select {
	case <-e.release:
	case <-e.over:
	}
	_, err := io.WriteString(dst, "converted")
	return nil, err
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

// pausedAuthorizer reports each destructive request once it is authorized.
type pausedAuthorizer struct {
	app.AdminAuthorizer
	passed chan struct{}
}

func (a pausedAuthorizer) RequireRecentAuth(sess domain.Session) error {
	err := a.AdminAuthorizer.RequireRecentAuth(sess)
	if a.passed != nil {
		a.passed <- struct{}{}
	}
	return err
}

// adminServer is one process over a data directory, wired as cmd/filebox does.
type adminServer struct {
	client
	dir     string
	disk    *testDisk
	clock   *testClock
	auth    *app.AuthService
	locks   *app.AccountLocks
	engine  pausedEngine
	passed  chan struct{} // set by pauseAuthorized
	log     *syncBuffer
	raw     *sql.DB // a second connection, to look at what is stored
	stop    func()
	mu      sync.Mutex
	answers bytes.Buffer // every administrative answer
}

type adminOptions struct {
	env          string // the administrator of the environment, created at the start
	pauseAuthz   bool
	requireAdmin bool
}

func startAdminServer(t *testing.T, dir string, disk *testDisk, opt adminOptions) *adminServer {
	t.Helper()
	path := filepath.Join(dir, "filebox.db")
	db, err := sqlite.Open(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	store, err := blobstore.New(filepath.Join(dir, "store"))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.CleanupTmp(); err != nil {
		t.Fatal(err)
	}
	raw, err := sql.Open("sqlite", path+"?_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)")
	if err != nil {
		t.Fatal(err)
	}
	s := &adminServer{
		dir: dir, disk: disk, raw: raw, log: &syncBuffer{}, locks: &app.AccountLocks{},
		clock:  &testClock{t: time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)},
		engine: pausedEngine{started: make(chan struct{}, 8), release: make(chan struct{}), over: t.Context().Done()},
	}
	disk.over = t.Context().Done()
	if opt.pauseAuthz {
		s.passed = make(chan struct{}, 8)
	}
	blobs := testBlobs{store, disk}
	log := slog.New(slog.NewTextHandler(s.log, &slog.HandlerOptions{Level: slog.LevelDebug}))
	params := crypto.Argon2Params{MemoryKiB: 64, Time: 1, Threads: 1}
	limits := app.Limits{ChunkSize: 16, UploadTTL: time.Hour, TicketTTL: time.Hour, DefaultMaxDocuments: 10}
	users, docsRepo, factors, accounts := sqlite.NewUserRepo(db), sqlite.NewDocumentRepo(db), sqlite.NewMFARepo(db), sqlite.NewAccountRepo(db)
	sessions, tickets := memstore.NewSessionStore(s.clock, 24*time.Hour), memstore.NewTicketStore(s.clock)
	docs := &app.DocumentService{
		Docs: docsRepo, Blobs: blobs, Sealer: crypto.NewSealer(), Compressor: compress.New(compress.Options{}),
		Tickets: tickets, Clock: s.clock, Limits: limits, Users: users,
	}
	uploads := &app.UploadService{Documents: docs, Clock: s.clock, Limits: limits}
	revoker := &app.Revoker{
		Sessions: sessions, Tickets: tickets, Uploads: uploads,
		Challenges:  memstore.NewChallengeStore(s.clock, memstore.ChallengeConfig{}),
		Enrollments: memstore.NewEnrollmentStore(s.clock, memstore.EnrollmentConfig{}),
	}
	s.auth = &app.AuthService{
		Users: users, Hasher: crypto.NewPasswordHasher(params), Keys: crypto.NewKeyManager(params),
		Sessions: sessions, Clock: s.clock,
		Config: app.AuthConfig{
			Registration: app.RegistrationOpen, SessionMaxAge: 24 * time.Hour,
			MFAEnrollment: true, MFARequireAdmin: opt.requireAdmin,
		},
		MFA: factors, Sealer: crypto.NewMFASealer(map[int][]byte{1: bytes.Repeat([]byte{7}, 32)}), TOTP: totp.New(),
		Challenges: revoker.Challenges, Enrollments: revoker.Enrollments, Locks: s.locks, Revoker: revoker,
	}
	conversions := app.NewConversionService(docs, sqlite.NewConversionRepo(db), sessions, s.engine)
	if err := conversions.Recover(t.Context()); err != nil {
		t.Fatal(err)
	}
	cleaner := app.NewCleaner(accounts, blobs, s.clock, log)
	admin := &app.AdminService{
		Users: users, Invites: sqlite.NewInviteRepo(db), Docs: docsRepo, Clock: s.clock,
		Authorizer: pausedAuthorizer{s.auth, s.passed}, MFA: factors, Accounts: accounts,
		Locks: s.locks, Revoker: revoker, Tickets: tickets, Cleaner: cleaner, EnvAdmin: opt.env,
	}
	if opt.env != "" {
		err := s.auth.EnsureAdmin(t.Context(), opt.env, adminPassword)
		if err != nil && !errors.Is(err, domain.ErrAccountInactive) && !errors.Is(err, domain.ErrAccountDeleting) {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	var workers sync.WaitGroup
	workers.Go(func() { cleaner.Run(ctx) })
	workers.Go(func() {
		if err := conversions.Run(ctx); err != nil && ctx.Err() == nil {
			t.Errorf("conversion worker: %v", err)
		}
	})
	srv := httptest.NewServer(httpapi.NewHandler(httpapi.Deps{
		Auth: s.auth, Docs: docs, Uploads: uploads, Admin: admin, Conversions: conversions, Logger: log,
	}))
	s.client = client{t: t, base: srv.URL}
	s.stop = sync.OnceFunc(func() {
		srv.Close()
		cancel()
		workers.Wait()
		raw.Close()
		db.Close()
	})
	t.Cleanup(s.stop)
	return s
}

func newAdminServer(t *testing.T) *adminServer {
	t.Helper()
	t.Parallel()
	return startAdminServer(t, t.TempDir(), &testDisk{}, adminOptions{env: adminNick})
}

// call sends a request and returns its status and answer. Administrative answers must carry
// an id of the server's own, whatever the client sends.
func (s *adminServer) call(method, path, token string, in any) (int, body) {
	s.t.Helper()
	var r io.Reader
	if in != nil {
		if text, ok := in.(string); ok {
			r = strings.NewReader(text)
		} else {
			b, _ := json.Marshal(in)
			r = bytes.NewReader(b)
		}
	}
	const forged = "00000000-0000-4000-8000-000000000001"
	resp, raw := s.do(method, path, token, r, map[string]string{"X-Request-ID": forged})
	out := body{}
	_ = json.Unmarshal(raw, &out)
	id := resp.Header.Get("X-Request-ID")
	if admin := strings.HasPrefix(path, "/v1/admin/"); admin != domain.ValidID(id) || id == forged {
		s.t.Errorf("%s %s: X-Request-ID %q", method, path, id)
	}
	if strings.HasPrefix(path, "/v1/admin/users") {
		s.mu.Lock()
		s.answers.Write(raw)
		s.mu.Unlock()
	}
	out["request_id"] = id
	return resp.StatusCode, out
}

func (s *adminServer) want(method, path, token string, in any, status int, code string) body {
	s.t.Helper()
	got, out := s.call(method, path, token, in)
	if c, _ := out["code"].(string); got != status || c != code {
		s.t.Fatalf("%s %s: %d %v, want %d %q", method, path, got, out, status, code)
	}
	return out
}

func (s *adminServer) login(nick, password string) string {
	s.t.Helper()
	return s.want("POST", "/v1/auth/login", "", body{"nickname": nick, "password": password}, 200, "")["access_token"].(string)
}

// addUser registers nick and returns its id and a session.
func (s *adminServer) addUser(nick string) (id, token string) {
	s.t.Helper()
	id = s.want("POST", "/v1/auth/register", "", creds(nick), 201, "")["id"].(string)
	return id, s.login(nick, mfaPassword)
}

// addAdmin creates an administrator the environment does not manage.
func (s *adminServer) addAdmin(nick string) (id, token string) {
	s.t.Helper()
	if err := s.auth.EnsureAdmin(s.t.Context(), nick, mfaPassword); err != nil {
		s.t.Fatal(err)
	}
	token = s.login(nick, mfaPassword)
	return s.want("GET", "/v1/me", token, nil, 200, "")["id"].(string), token
}

func (s *adminServer) upload(token, name, content string) string {
	s.t.Helper()
	return s.want("POST", "/v1/documents?name="+name, token, content, 201, "")["id"].(string)
}

func (s *adminServer) wantContent(token, id, content string) {
	s.t.Helper()
	resp, b := s.do("GET", "/v1/documents/"+id+"/content", token, nil, nil)
	if resp.StatusCode != 200 || string(b) != content {
		s.t.Fatalf("content of %s: %d %q", id, resp.StatusCode, b)
	}
}

func (s *adminServer) ticket(token, id string) string {
	s.t.Helper()
	return s.want("POST", "/v1/documents/"+id+"/download-ticket", token, nil, 201, "")["url"].(string)
}

// files lists the ids of the blobs on disk; unfinished files count as their name.
func (s *adminServer) files() []string {
	s.t.Helper()
	out := []string{}
	err := filepath.WalkDir(filepath.Join(s.dir, "store"), func(path string, d fs.DirEntry, err error) error {
		if errors.Is(err, fs.ErrNotExist) {
			return nil // removed meanwhile
		}
		if err == nil && !d.IsDir() {
			out = append(out, strings.TrimSuffix(d.Name(), ".fbx"))
		}
		return err
	})
	if err != nil {
		s.t.Fatal(err)
	}
	return out
}

func (s *adminServer) wantFiles(ids ...string) {
	s.t.Helper()
	slices.Sort(ids)
	s.eventually("the expected files", func() bool {
		got := s.files()
		slices.Sort(got)
		return slices.Equal(got, ids)
	})
}

func (s *adminServer) eventually(what string, cond func() bool) {
	s.t.Helper()
	for deadline := time.Now().Add(10 * time.Second); !cond(); time.Sleep(2 * time.Millisecond) {
		if time.Now().After(deadline) {
			s.t.Fatalf("timed out waiting for %s", what)
		}
	}
}

func (s *adminServer) gone(admin, id string) func() bool {
	return func() bool {
		status, _ := s.call("GET", "/v1/admin/users/"+id, admin, nil)
		return status == 404
	}
}

func (s *adminServer) count(query string, args ...any) (n int) {
	s.t.Helper()
	if err := s.raw.QueryRow(query, args...).Scan(&n); err != nil {
		s.t.Fatal(err)
	}
	return n
}

func (s *adminServer) exec(query string, args ...any) {
	s.t.Helper()
	if _, err := s.raw.Exec(query, args...); err != nil {
		s.t.Fatal(err)
	}
}

// wantAudit expects exactly one entry for the request of answer.
func (s *adminServer) wantAudit(answer body, actor, action, target, document, result string) {
	s.t.Helper()
	if n := s.count(`SELECT count(*) FROM admin_audit WHERE correlation_id = ?`, answer["request_id"]); n != 1 {
		s.t.Fatalf("%d audit entries for %s %s, want 1", n, action, result)
	}
	if s.count(`SELECT count(*) FROM admin_audit WHERE correlation_id = ? AND actor_id = ? AND action = ?
		AND target_user_id = ? AND target_document_id = ? AND result = ? AND at > 0`,
		answer["request_id"], actor, action, target, document, result) != 1 {
		s.t.Fatalf("audit of the request is not %s %s %s", action, target, result)
	}
}

// adminRoutes are the administrative routes; destructive ones need a recent authentication.
var adminRoutes = []struct {
	route, body, action string
	destructive         bool
}{
	{"POST /v1/admin/invites", "{}", "", false},
	{"GET /v1/admin/invites", "", "", false},
	{"DELETE /v1/admin/invites/{id}", "", "", false},
	{"GET /v1/admin/users", "", "", false},
	{"GET /v1/admin/users/{id}", "", "", false},
	{"PATCH /v1/admin/users/{id}", `{"max_documents":1}`, "", false},
	{"GET /v1/admin/users/{id}/documents", "", "", false},
	{"POST /v1/admin/users/{id}/activate", "", domain.AuditUserActivate, false},
	{"POST /v1/admin/users/{id}/deactivate", "", domain.AuditUserDeactivate, true},
	{"DELETE /v1/admin/users/{id}/documents/{doc}", "", domain.AuditDocumentDelete, true},
	// Malformed on purpose: whoever may not delete learns nothing about the body.
	{"POST /v1/admin/users/{id}/deletion", `{"unknown":`, domain.AuditUserDelete, true},
}

// refusedEverywhere expects token to be refused by every route, or by the destructive ones.
func (s *adminServer) refusedEverywhere(token, actor, target, doc string, status int, code string, onlyDestructive bool) {
	s.t.Helper()
	for _, r := range adminRoutes {
		if onlyDestructive && !r.destructive {
			continue
		}
		method, path, _ := strings.Cut(r.route, " ")
		path = strings.NewReplacer("{id}", target, "{doc}", doc).Replace(path)
		out := s.want(method, path, token, r.body, status, code)
		switch {
		case status == http.StatusUnauthorized || r.action == "":
			if s.count(`SELECT count(*) FROM admin_audit WHERE correlation_id = ?`, out["request_id"]) != 0 {
				s.t.Fatalf("%s: audited without a known actor or an account operation", r.route)
			}
		case r.action == domain.AuditDocumentDelete:
			s.wantAudit(out, actor, r.action, target, doc, code)
		default:
			s.wantAudit(out, actor, r.action, target, "", code)
		}
	}
}

// ADM01.
func TestAdminAccess(t *testing.T) {
	s := newAdminServer(t)
	root := s.login(adminNick, adminPassword)
	aliceID, alice := s.addUser("alice")
	doc := s.upload(alice, "a.txt", "content of alice")
	otherID, other := s.addAdmin("other")

	s.refusedEverywhere("", "", aliceID, doc, 401, "unauthorized", false)
	s.refusedEverywhere(alice, aliceID, aliceID, doc, 403, "forbidden", false)

	// The role and the state of the stored account count, not the ones of the session.
	s.exec(`UPDATE users SET role = 'user' WHERE id = ?`, otherID)
	s.refusedEverywhere(other, otherID, aliceID, doc, 403, "forbidden", false)
	s.exec(`UPDATE users SET role = 'admin', status = 'inactive' WHERE id = ?`, otherID)
	s.refusedEverywhere(other, "", aliceID, doc, 401, "unauthorized", false)

	ended := s.login(adminNick, adminPassword)
	s.want("POST", "/v1/auth/logout", ended, nil, 204, "")
	s.refusedEverywhere(ended, "", aliceID, doc, 401, "unauthorized", false)

	// Five minutes after the login only what is not destructive goes on.
	s.clock.advance(5*time.Minute + time.Second)
	rootID := s.want("GET", "/v1/me", root, nil, 200, "")["id"].(string)
	s.refusedEverywhere(root, rootID, aliceID, doc, 403, "reauthentication_required", true)
	s.want("GET", "/v1/admin/users/"+aliceID, root, nil, 200, "")
	s.want("POST", "/v1/admin/users/"+otherID+"/activate", root, nil, 200, "")
	s.want("POST", "/v1/auth/reauthenticate", root, body{"password": adminPassword}, 200, "")
	out := s.want("DELETE", "/v1/admin/users/"+aliceID+"/documents/"+doc, root, nil, 204, "")
	s.wantAudit(out, rootID, domain.AuditDocumentDelete, aliceID, doc, "ok")

	if n := s.count(`SELECT count(*) FROM users WHERE status = 'active'`); n != 3 {
		t.Fatalf("%d active accounts, want 3", n)
	}
	s.want("GET", "/v1/admin/nothing", "", nil, 404, "") // still correlated
}

// ADM01: with the policy on, neither a challenge nor an older session administers.
func TestAdminAccessWithoutFactor(t *testing.T) {
	t.Parallel()
	s := startAdminServer(t, t.TempDir(), &testDisk{}, adminOptions{env: adminNick, requireAdmin: true})
	aliceID, _ := s.addUser("alice")
	in := body{"nickname": adminNick, "password": adminPassword}
	login := s.want("POST", "/v1/auth/login", "", in, 200, "")
	if login["status"] != "enrollment_required" {
		t.Fatalf("login = %v", login)
	}
	s.refusedEverywhere(login["challenge_token"].(string), "", aliceID, aliceID, 401, "unauthorized", false)

	s.auth.Config.MFARequireAdmin = false
	root := s.login(adminNick, adminPassword)
	rootID := s.want("GET", "/v1/me", root, nil, 200, "")["id"].(string)
	s.auth.Config.MFARequireAdmin = true
	s.refusedEverywhere(root, rootID, aliceID, aliceID, 403, "mfa_enrollment_required", false)
}

// enableMFA gives the account of token a second factor and returns a new session.
func (s *adminServer) enableMFA(token string) (newToken, secret string) {
	s.t.Helper()
	setup := s.want("POST", "/v1/auth/mfa/enroll/start", token, body{"password": mfaPassword}, 200, "")
	secret = setup["secret"].(string)
	out := s.want("POST", "/v1/auth/mfa/enroll/confirm", token, body{"enrollment_id": setup["enrollment_id"], "code": s.nextCode(secret)}, 200, "")
	return out["access_token"].(string), secret
}

func (s *adminServer) nextCode(secret string) string {
	s.t.Helper()
	s.clock.advance(30 * time.Second)
	c, err := otp.GenerateCode(secret, s.clock.Now())
	if err != nil {
		s.t.Fatal(err)
	}
	return c
}

// ADM02.
func TestDeactivateEndsAccessAndKeepsData(t *testing.T) {
	s := newAdminServer(t)
	root := s.login(adminNick, adminPassword)
	aliceID, alice := s.addUser("alice")
	alice, secret := s.enableMFA(alice)
	doc := s.upload(alice, "notes.md", "# notes")
	ticket := s.ticket(alice, doc)
	up := "/v1/uploads/" + s.want("POST", "/v1/uploads", alice, body{"name": "big.bin"}, 201, "")["id"].(string)
	s.want("PUT", up+"/chunks/0", alice, "0123456789abcdef", 200, "")
	job := s.want("POST", "/v1/documents/"+doc+"/conversions", alice, body{"target_format": "html"}, 202, "")["id"].(string)
	<-s.engine.started
	challenge := s.want("POST", "/v1/auth/login", "", creds("alice"), 200, "")["challenge_token"]

	path := "/v1/admin/users/" + aliceID
	out := s.want("POST", path+"/deactivate", root, nil, 200, "")
	if out["status"] != "inactive" || out["mfa_enabled"] != true || out["documents"] != 1.0 || out["pending_files"] != 0.0 {
		t.Fatalf("deactivated = %v", out)
	}
	s.want("GET", "/v1/me", alice, nil, 401, "unauthorized")
	s.want("GET", ticket, "", nil, 404, "not_found")
	s.want("PUT", up+"/chunks/1", alice, "x", 401, "unauthorized")
	s.want("POST", "/v1/auth/mfa/verify", "", body{"challenge_token": challenge, "code": s.nextCode(secret)}, 410, "challenge_expired")
	s.want("POST", "/v1/auth/login", "", creds("alice"), 403, "account_inactive")

	close(s.engine.release)
	s.eventually("the conversion to fail", func() bool {
		return s.count(`SELECT count(*) FROM conversions WHERE id = ? AND status = 'failed' AND error_code = 'authorization_expired'`, job) == 1
	})
	if n := s.count(`SELECT count(*) FROM documents WHERE owner_id = ?`, aliceID); n != 1 {
		t.Fatalf("%d documents after a late publication, want 1", n)
	}
	s.wantFiles(doc)

	s.want("POST", path+"/deactivate", root, nil, 200, "") // repeating it changes nothing
	if out := s.want("POST", path+"/activate", root, nil, 200, ""); out["status"] != "active" || out["mfa_enabled"] != true {
		t.Fatalf("activated = %v", out)
	}
	s.want("GET", "/v1/me", alice, nil, 401, "unauthorized")
	s.want("GET", ticket, "", nil, 404, "not_found")
	login := s.want("POST", "/v1/auth/login", "", creds("alice"), 200, "")
	if login["status"] != "mfa_required" {
		t.Fatalf("login after the activation = %v", login)
	}
	verified := s.want("POST", "/v1/auth/mfa/verify", "", body{"challenge_token": login["challenge_token"], "code": s.nextCode(secret)}, 200, "")
	alice = verified["access_token"].(string)
	s.want("GET", up, alice, nil, 404, "not_found")
	s.wantContent(alice, doc, "# notes")
}

// ADM02: a request that passed the authentication and wrote its file does not publish it.
func TestDeactivateDuringPublication(t *testing.T) {
	t.Parallel()
	disk := &testDisk{}
	s := startAdminServer(t, t.TempDir(), disk, adminOptions{env: adminNick})
	commits, resume := disk.pause()
	root := s.login(adminNick, adminPassword)
	aliceID, alice := s.addUser("alice")
	answer := make(chan string)
	go func() {
		_, out := s.call("POST", "/v1/documents?name=late.txt", alice, "late")
		code, _ := out["code"].(string)
		answer <- code
	}()
	s.wantFiles(<-commits)
	s.want("POST", "/v1/admin/users/"+aliceID+"/deactivate", root, nil, 200, "")
	resume()
	if code := <-answer; code != "account_inactive" {
		t.Fatalf("late upload: %q", code)
	}
	s.wantFiles()
}

// ADM03.
func TestAdminDeletesOneDocument(t *testing.T) {
	s := newAdminServer(t)
	root := s.login(adminNick, adminPassword)
	rootID := s.want("GET", "/v1/me", root, nil, 200, "")["id"].(string)
	aliceID, alice := s.addUser("alice")
	bobID, bob := s.addUser("bob")
	first := s.upload(alice, "first-name.txt", "same content")
	s.clock.advance(time.Second)
	second := s.upload(alice, "second-name.txt", "same content")
	bobs := s.upload(bob, "bob.txt", "same content")
	firstTicket, secondTicket := s.ticket(alice, first), s.ticket(alice, second)

	docs := "/v1/admin/users/" + aliceID + "/documents"
	list := func(shared ...bool) {
		t.Helper()
		items := s.want("GET", docs, root, nil, 200, "")["items"].([]any)
		if len(items) != len(shared) {
			t.Fatalf("documents = %v", items)
		}
		for i, it := range items {
			d := it.(body)
			wantKeys(t, d, "id", "owner_id", "size", "stored_size", "created_at", "shared")
			if d["owner_id"] != aliceID || d["size"] != 12.0 || d["shared"] != shared[i] {
				t.Fatalf("document %d = %v, want shared %v", i, d, shared[i])
			}
		}
		if len(items) > 0 && items[0].(body)["id"] != second {
			t.Fatal("not newest first")
		}
	}
	list(true, true)

	// The document exists, but it is not of the user in the path.
	for _, path := range []string{docs + "/" + bobs, "/v1/admin/users/" + bobID + "/documents/" + first, docs + "/" + domain.NewID()} {
		s.want("DELETE", path, root, nil, 404, "not_found")
	}
	out := s.want("DELETE", docs+"/not-an-id-but-a-name.txt", root, nil, 404, "not_found")
	s.wantAudit(out, rootID, domain.AuditDocumentDelete, aliceID, "", "not_found")
	list(true, true)
	stored := s.want("GET", "/v1/admin/users/"+aliceID, root, nil, 200, "")["stored_bytes"]

	out = s.want("DELETE", docs+"/"+first, root, nil, 204, "")
	s.wantAudit(out, rootID, domain.AuditDocumentDelete, aliceID, first, "ok")
	out = s.want("DELETE", docs+"/"+first, root, nil, 404, "not_found")
	s.wantAudit(out, rootID, domain.AuditDocumentDelete, aliceID, first, "not_found")
	list(false)
	if u := s.want("GET", "/v1/admin/users/"+aliceID, root, nil, 200, ""); u["documents"] != 1.0 || u["stored_bytes"] != stored {
		t.Fatalf("usage after deleting twice = %v, want 1 document and %v bytes", u, stored)
	}
	s.want("GET", firstTicket, "", nil, 404, "not_found")
	if resp, b := s.do("GET", secondTicket, "", nil, nil); resp.StatusCode != 200 || string(b) != "same content" {
		t.Fatalf("ticket of the other copy: %d %q", resp.StatusCode, b)
	}
	s.wantContent(alice, second, "same content")
	s.wantFiles(first, bobs) // the shared file has the id of the document that wrote it

	s.want("DELETE", docs+"/"+second, root, nil, 204, "")
	s.wantFiles(bobs)
	s.wantContent(bob, bobs, "same content")
	list()
	s.want("GET", "/v1/admin/users/"+domain.NewID()+"/documents", root, nil, 404, "not_found")
}

// ADM04.
func TestDeleteUserSurvivesFailureAndRestart(t *testing.T) {
	t.Parallel()
	dir, disk := t.TempDir(), &testDisk{}
	opt := adminOptions{env: adminNick}
	s := startAdminServer(t, dir, disk, opt)
	root := s.login(adminNick, adminPassword)
	rootID := s.want("GET", "/v1/me", root, nil, 200, "")["id"].(string)
	aliceID, alice := s.addUser("alice")
	_, bob := s.addUser("bob")
	alice, _ = s.enableMFA(alice)
	stuck, source := s.upload(alice, "stuck.txt", "cannot go"), s.upload(alice, "notes.md", "# notes")
	bobs := s.upload(bob, "bob.txt", "cannot go")
	ticket := s.ticket(alice, source)
	s.want("PUT", "/v1/uploads/"+s.want("POST", "/v1/uploads", alice, body{"name": "big.bin"}, 201, "")["id"].(string)+"/chunks/0", alice, "0123456789abcdef", 200, "")
	s.want("POST", "/v1/documents/"+source+"/conversions", alice, body{"target_format": "html"}, 202, "")
	<-s.engine.started
	disk.breakBlobs(stuck)

	path := "/v1/admin/users/" + aliceID
	confirm := body{"confirm_nickname": "alice"}
	out := s.want("POST", path+"/deletion", root, confirm, 202, "")
	s.wantAudit(out, rootID, domain.AuditUserDelete, aliceID, "", "ok")
	// Two documents and the output that the running conversion may still write.
	if out["status"] != "deleting" || out["documents"] != 0.0 || out["stored_bytes"] != 0.0 || out["mfa_enabled"] != false || out["pending_files"] != 3.0 {
		t.Fatalf("deletion = %v", out)
	}
	s.want("GET", "/v1/me", alice, nil, 401, "unauthorized")
	s.want("GET", ticket, "", nil, 404, "not_found")
	s.want("POST", "/v1/auth/login", "", creds("alice"), 401, "invalid_credentials")
	s.want("POST", path+"/activate", root, nil, 409, "account_deleting")
	s.want("POST", path+"/deactivate", root, nil, 409, "account_deleting")

	left := func(n float64) func() bool {
		return func() bool {
			u := s.want("GET", path, root, nil, 200, "")
			return u["status"] == "deleting" && u["pending_files"] == n
		}
	}
	s.eventually("everything but the broken file to go", left(1))
	if files := s.files(); len(files) != 3 || slices.Contains(files, source) {
		t.Fatalf("files = %v, want the broken one, the one of bob and the unfinished output", files)
	}
	// The conversion ends after the queue was drained, and leaves nothing behind.
	close(s.engine.release)
	s.wantFiles(stuck, bobs)
	s.want("POST", path+"/deletion", root, body{"confirm_nickname": "wrong"}, 400, "confirmation_mismatch")
	s.want("POST", path+"/deletion", root, confirm, 202, "") // a retry, still failing
	s.eventually("the retry to fail", left(1))

	s.stop()
	s = startAdminServer(t, dir, disk, opt)
	root = s.login(adminNick, adminPassword)
	s.eventually("the first pass after the restart", func() bool { return strings.Contains(s.log.String(), stuck) })
	if !left(1)() {
		t.Fatal("the deletion was finished with a file left")
	}
	s.wantFiles(stuck, bobs)
	s.stop()

	disk.breakBlobs()
	s = startAdminServer(t, dir, disk, opt)
	root = s.login(adminNick, adminPassword)
	s.eventually("the account to go", s.gone(root, aliceID)) // without asking again
	s.wantFiles(bobs)
	if s.count(`SELECT count(*) FROM admin_audit WHERE action = 'user.deleted' AND actor_id = '' AND target_user_id = ? AND result = 'ok'`, aliceID) != 1 {
		t.Fatal("the end of the deletion was not audited once")
	}
	s.want("POST", path+"/deletion", root, confirm, 404, "not_found")
	for _, table := range []string{"documents WHERE owner_id", "conversions WHERE owner_id", "pending_blobs WHERE owner_id", "mfa_factors WHERE user_id"} {
		if n := s.count(`SELECT count(*) FROM `+table+` = ?`, aliceID); n != 0 {
			t.Fatalf("%d rows left in %s", n, table)
		}
	}
	s.wantContent(s.login("bob", mfaPassword), bobs, "cannot go")
	s.addUser("alice") // the nickname is free again
}

// ADM04: the file of a conversion is published on disk after the clean-up already removed the
// account, and still does not stay.
func TestDeleteUserDuringConversionPublication(t *testing.T) {
	t.Parallel()
	disk := &testDisk{}
	s := startAdminServer(t, t.TempDir(), disk, adminOptions{env: adminNick})
	root := s.login(adminNick, adminPassword)
	aliceID, alice := s.addUser("alice")
	doc := s.upload(alice, "notes.md", "# notes")
	s.want("POST", "/v1/documents/"+doc+"/conversions", alice, body{"target_format": "html"}, 202, "")
	<-s.engine.started
	s.want("POST", "/v1/admin/users/"+aliceID+"/deletion", root, body{"confirm_nickname": "alice"}, 202, "")
	s.eventually("the account to go", s.gone(root, aliceID))
	commits, resume := disk.pause()
	close(s.engine.release)
	late := <-commits
	s.wantFiles(late)
	resume()
	s.wantFiles()
}

// ADM05: both requests are authorized before either changes anything.
func TestAdminsDeactivateEachOther(t *testing.T) {
	t.Parallel()
	s := startAdminServer(t, t.TempDir(), &testDisk{}, adminOptions{pauseAuthz: true})
	firstID, first := s.addAdmin("first")
	secondID, second := s.addAdmin("second")
	for _, op := range []string{"/deactivate", "/deletion"} {
		unlock := []func(){s.locks.Lock(firstID), s.locks.Lock(secondID)}
		type answer struct {
			status int
			code   any
		}
		got := make(chan answer, 2)
		for _, r := range []struct{ token, target, nick string }{{first, secondID, "second"}, {second, firstID, "first"}} {
			go func() {
				status, out := s.call("POST", "/v1/admin/users/"+r.target+op, r.token, body{"confirm_nickname": r.nick})
				got <- answer{status, out["code"]}
			}()
		}
		<-s.passed
		<-s.passed
		unlock[0]()
		unlock[1]()
		a, b := <-got, <-got
		if a.status > b.status {
			a, b = b, a
		}
		if a.status/100 != 2 || b.status != 409 || b.code != "last_admin" {
			t.Fatalf("%s: %v and %v, want one success and one last_admin", op, a, b)
		}
		if n := s.count(`SELECT count(*) FROM users WHERE role = 'admin' AND status = 'active'`); n != 1 {
			t.Fatalf("%s: %d active administrators, want 1", op, n)
		}
		if op == "/deactivate" {
			s.exec(`UPDATE users SET status = 'active'`)
			first, second = s.login("first", mfaPassword), s.login("second", mfaPassword)
		}
	}
}

// ADM05.
func TestAdminOwnAndEnvironmentAccounts(t *testing.T) {
	t.Parallel()
	dir, disk := t.TempDir(), &testDisk{}
	opt := adminOptions{env: "ROOT"}
	s := startAdminServer(t, dir, disk, adminOptions{env: adminNick})
	rootID := s.want("GET", "/v1/me", s.login(adminNick, adminPassword), nil, 200, "")["id"].(string)
	s.stop()

	s = startAdminServer(t, dir, disk, opt) // the same account, whatever the case
	otherID, other := s.addAdmin("other")
	root := s.login(adminNick, adminPassword)
	for _, op := range []struct{ path, action string }{{"/deactivate", domain.AuditUserDeactivate}, {"/deletion", domain.AuditUserDelete}} {
		out := s.want("POST", "/v1/admin/users/"+otherID+op.path, other, body{"confirm_nickname": "other"}, 409, "self_operation")
		s.wantAudit(out, otherID, op.action, otherID, "", "self_operation")
		out = s.want("POST", "/v1/admin/users/"+rootID+op.path, other, body{"confirm_nickname": adminNick}, 409, "admin_managed_by_environment")
		s.wantAudit(out, otherID, op.action, rootID, "", "admin_managed_by_environment")
	}
	for id, managed := range map[string]bool{rootID: true, otherID: false} {
		if u := s.want("GET", "/v1/admin/users/"+id, root, nil, 200, ""); u["managed_by_environment"] != managed {
			t.Fatalf("user = %v, want managed %v", u, managed)
		}
	}

	// An account blocked or being deleted when the environment starts to name it stays so.
	s.want("POST", "/v1/admin/users/"+otherID+"/deactivate", root, nil, 200, "")
	s.stop()
	s = startAdminServer(t, dir, disk, adminOptions{env: "other"})
	root = s.login(adminNick, adminPassword)
	if u := s.want("GET", "/v1/admin/users/"+otherID, root, nil, 200, ""); u["status"] != "inactive" {
		t.Fatalf("the restart changed the account: %v", u)
	}
	s.stop()
	s = startAdminServer(t, dir, disk, opt)
	root = s.login(adminNick, adminPassword)
	stuck := domain.NewID()
	disk.breakBlobs(stuck)
	s.exec(`INSERT INTO pending_blobs(blob_id, owner_id) VALUES (?, ?)`, stuck, otherID)
	s.want("POST", "/v1/admin/users/"+otherID+"/deletion", root, body{"confirm_nickname": "other"}, 202, "")
	s.stop()
	s = startAdminServer(t, dir, disk, adminOptions{env: "other"})
	root = s.login(adminNick, adminPassword)
	if u := s.want("GET", "/v1/admin/users/"+otherID, root, nil, 200, ""); u["status"] != "deleting" {
		t.Fatalf("the restart brought the account back: %v", u)
	}
	if n := s.count(`SELECT count(*) FROM users`); n != 2 {
		t.Fatalf("%d accounts, want 2", n)
	}
}

// ADM06.
func TestDeletionConfirmationAndSecrets(t *testing.T) {
	s := newAdminServer(t)
	root := s.login(adminNick, adminPassword)
	rootID := s.want("GET", "/v1/me", root, nil, 200, "")["id"].(string)
	aliceID, alice := s.addUser("alice-nickname")
	doc := s.upload(alice, "private-name.txt", "private content")
	sha := s.want("GET", "/v1/documents/"+doc, alice, nil, 200, "")["sha256"].(string)
	path := "/v1/admin/users/" + aliceID + "/deletion"
	for _, tc := range []struct{ in, code string }{
		{`{"confirm_nickname":"Alice-Nickname"}`, "confirmation_mismatch"},
		{`{"confirm_nickname":" alice-nickname"}`, "confirmation_mismatch"},
		{`{"confirm_nickname":"alice-nickname","force":true}`, "invalid_request"},
		{`{"confirm_nickname":""}`, "invalid_request"},
		{`{}`, "invalid_request"},
		{``, "invalid_request"},
	} {
		out := s.want("POST", path, root, tc.in, 400, tc.code)
		s.wantAudit(out, rootID, domain.AuditUserDelete, aliceID, "", tc.code)
	}
	s.want("GET", "/v1/me", alice, nil, 200, "") // a cancelled deletion touches nothing

	// A double click: neither fails, and the deletion is recorded once.
	s.disk.breakBlobs(doc)
	var clicks sync.WaitGroup
	for range 2 {
		clicks.Go(func() {
			if status, out := s.call("POST", path, root, body{"confirm_nickname": "alice-nickname"}); status != 202 {
				t.Errorf("double click: %d %v", status, out)
			}
		})
	}
	clicks.Wait()
	if n := s.count(`SELECT count(*) FROM admin_audit WHERE action = 'user.delete' AND result = 'ok'`); n != 1 {
		t.Fatalf("%d deletions recorded, want 1", n)
	}
	s.eventually("the failure in the log", func() bool { return strings.Contains(s.log.String(), doc) })
	s.disk.breakBlobs()
	s.call("POST", path, root, body{"confirm_nickname": "alice-nickname"})
	s.eventually("the account to go", s.gone(root, aliceID))

	var audit strings.Builder
	rows, err := s.raw.Query(`SELECT concat_ws('|', actor_id, target_user_id, target_document_id, action, result, correlation_id) FROM admin_audit`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var row string
		if err := rows.Scan(&row); err != nil {
			t.Fatal(err)
		}
		audit.WriteString(row + "\n")
	}
	secrets := []string{mfaPassword, adminPassword, root, alice, "private-name", "private content", sha, "text/plain", "octet-stream"}
	for where, text := range map[string]string{"log": s.log.String(), "audit": audit.String(), "answers": s.answers.String()} {
		if text == "" {
			t.Fatalf("no %s to check", where)
		}
		for _, secret := range secrets {
			if strings.Contains(text, secret) {
				t.Errorf("the %s has %q", where, secret)
			}
		}
		if where != "answers" && strings.Contains(strings.ToLower(text), "alice-nickname") {
			t.Errorf("the %s has the nickname", where)
		}
	}
}
