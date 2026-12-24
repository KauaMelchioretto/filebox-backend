// Package e2e holds the acceptance tests of the whole server: they run the compiled binary with
// a real data directory and talk to it only over HTTP. The data directory is touched directly
// only to prepare an old database, to inject a storage failure or to look for leaks.
//
// What needs a controlled clock stays in the unit tests named by each test's comment.
package e2e

import (
	"bytes"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pquerna/otp/hotp"
	_ "modernc.org/sqlite"
)

var serverBinary string // absolute path

func TestMain(m *testing.M) {
	os.Exit(func() int {
		// Not the system's temporary directory: Windows scans every start of a program there,
		// and each conversion starts one. /bin is ignored by Git.
		root, err := filepath.Abs("../../bin")
		if err == nil {
			err = os.MkdirAll(root, 0o755)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		dir, err := os.MkdirTemp(root, "e2e")
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		defer os.RemoveAll(dir)
		serverBinary = filepath.Join(dir, "filebox")
		if runtime.GOOS == "windows" {
			serverBinary += ".exe"
		}
		if out, err := exec.Command("go", "build", "-o", serverBinary, "../../cmd/filebox").CombinedOutput(); err != nil {
			fmt.Fprintf(os.Stderr, "build the server: %v\n%s", err, out)
			return 1
		}
		return m.Run()
	}())
}

const (
	adminNick = "env-admin"
	adminPass = "admin password 1"
)

// Settings of the second factor policy, as name=value.
const (
	enrollmentOn  = "FILEBOX_MFA_ENROLLMENT=on"
	enrollmentOff = "FILEBOX_MFA_ENROLLMENT=off"
	remindersOn   = "FILEBOX_MFA_REMINDERS=on"
	adminMustOn   = "FILEBOX_MFA_REQUIRE_ADMIN=on"
	newMustOn     = "FILEBOX_MFA_REQUIRE_NEW_ACCOUNTS=on"
	newMustOff    = "FILEBOX_MFA_REQUIRE_NEW_ACCOUNTS=off"
	inviteOnly    = "FILEBOX_REGISTRATION=invite"
)

func mfaKey(fill byte) string {
	return "FILEBOX_MFA_KEYS=1:" + base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{fill}, 32))
}

type server struct {
	t    *testing.T
	dir  string
	env  map[string]string
	base string
	cmd  *exec.Cmd
	exit chan struct{}
	http *http.Client

	mu      sync.Mutex
	log     bytes.Buffer
	secrets map[string]string // value to what it is
}

// start runs a server on an empty data directory. When the test ends, nothing secret that went
// through the API may be in its log.
func start(t *testing.T, env ...string) *server {
	t.Helper()
	return startAt(t, t.TempDir(), env...)
}

func startAt(t *testing.T, dir string, env ...string) *server {
	t.Helper()
	s := &server{t: t, dir: dir, http: &http.Client{Timeout: 30 * time.Second}, secrets: map[string]string{}, env: map[string]string{
		"FILEBOX_DATA_DIR":                dir,
		"FILEBOX_ARGON2_MEMORY_KIB":       "16", // the minimum for its two threads
		"FILEBOX_REGISTRATION":            "open",
		"FILEBOX_ADMIN_NICKNAME":          adminNick,
		"FILEBOX_ADMIN_PASSWORD":          adminPass,
		"FILEBOX_MIN_FREE_BYTES":          "0",
		"FILEBOX_DEFAULT_MAX_DOCUMENTS":   "50",
		"FILEBOX_RATE_LIMIT_RPS":          "100000",
		"FILEBOX_RATE_LIMIT_BURST":        "100000",
		"FILEBOX_AUTH_RATE_LIMIT_PER_MIN": "6000000",
		"FILEBOX_AUTH_RATE_LIMIT_BURST":   "100000",
	}}
	s.secret("administrator password", adminPass)
	t.Cleanup(func() {
		s.stop()
		s.http.CloseIdleConnections()
		s.checkLog()
		if t.Failed() {
			t.Logf("server log:\n%s", s.logText())
		}
	})
	s.restart(env...)
	return s
}

// Write implements io.Writer for the output of the server.
func (s *server) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.log.Write(p)
}

func (s *server) logText() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.log.String()
}

func (s *server) secret(what, value string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.secrets[value] = what
}

func (s *server) checkLog() {
	log := s.logText()
	for value, what := range s.secrets {
		if value != "" && strings.Contains(log, value) {
			s.t.Errorf("the server log has a %s", what)
		}
	}
}

// stop kills the process, as a power cut would. The next start must recover from it.
func (s *server) stop() {
	if s.cmd == nil {
		return
	}
	_ = s.cmd.Process.Kill()
	<-s.exit
	s.cmd = nil
}

// restart kills the server, if running, applies env over the previous settings and starts it.
func (s *server) restart(env ...string) {
	s.t.Helper()
	s.stop()
	s.set(env)
	for range 5 { // another process may take the port first
		if s.launch() {
			return
		}
	}
	s.t.Fatalf("the server did not start:\n%s", s.logText())
}

// refuses starts the server with env and requires it to exit with an error.
func (s *server) refuses(env ...string) {
	s.t.Helper()
	s.stop()
	before := maps.Clone(s.env)
	s.set(env)
	if s.launch() {
		s.t.Errorf("the server started with %v", env)
	}
	s.stop()
	s.env = before
}

func (s *server) set(env []string) {
	for _, kv := range env {
		k, v, _ := strings.Cut(kv, "=")
		s.env[k] = v
		if k == "FILEBOX_MFA_KEYS" {
			for key := range strings.SplitSeq(v, ",") {
				_, key, _ = strings.Cut(key, ":")
				s.secret("server key", key)
			}
		}
	}
}

func (s *server) launch() bool {
	s.t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		s.t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	cmd := exec.Command(serverBinary)
	cmd.Env = []string{"FILEBOX_ADDR=" + addr}
	for _, k := range []string{"SYSTEMROOT", "TEMP", "TMP", "TMPDIR"} {
		if v := os.Getenv(k); v != "" {
			cmd.Env = append(cmd.Env, k+"="+v)
		}
	}
	for k, v := range s.env {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	cmd.Stdout, cmd.Stderr = s, s
	if err := cmd.Start(); err != nil {
		s.t.Fatal(err)
	}
	exit := make(chan struct{})
	s.cmd, s.base, s.exit = cmd, "http://"+addr, exit
	go func() {
		_ = cmd.Wait()
		close(exit)
	}()
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); {
		if resp, err := s.http.Get(s.base + "/readyz"); err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return true
			}
		}
		select {
		case <-exit:
			s.cmd = nil
			return false
		case <-time.After(20 * time.Millisecond):
		}
	}
	s.stop()
	return false
}

// ---- requests ----

type obj = map[string]any

type response struct {
	t      *testing.T
	what   string
	status int
	header http.Header
	body   []byte
	json   obj
}

// send makes a request. body may be nil, []byte or something to encode as JSON.
func (s *server) send(method, path, token string, body any, header ...string) (response, error) {
	out := response{t: s.t, what: method + " " + path}
	var r io.Reader
	contentType := ""
	switch b := body.(type) {
	case nil:
	case []byte:
		r, contentType = bytes.NewReader(b), "application/octet-stream"
	default:
		enc, err := json.Marshal(b)
		if err != nil {
			return out, err
		}
		r, contentType = bytes.NewReader(enc), "application/json"
	}
	req, err := http.NewRequest(method, s.base+path, r)
	if err != nil {
		return out, err
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for i := 0; i+1 < len(header); i += 2 {
		req.Header.Set(header[i], header[i+1])
	}
	resp, err := s.http.Do(req)
	if err != nil {
		return out, err
	}
	defer resp.Body.Close()
	out.status, out.header = resp.StatusCode, resp.Header
	if out.body, err = io.ReadAll(resp.Body); err != nil {
		return out, err
	}
	if strings.Contains(resp.Header.Get("Content-Type"), "json") {
		if err := json.Unmarshal(out.body, &out.json); err != nil {
			return out, fmt.Errorf("%s: %w", out.what, err)
		}
		s.collect(out.json)
		if cc := out.header.Get("Cache-Control"); out.status < 300 && cc != "no-store" {
			s.t.Errorf("%s: Cache-Control %q", out.what, cc)
		}
	}
	return out, nil
}

// collect remembers every secret of an answer for checkLog.
func (s *server) collect(o obj) {
	for _, k := range []string{"access_token", "challenge_token", "recovery_key", "secret", "otpauth_uri"} {
		if v, ok := o[k].(string); ok {
			s.secret(k, v)
		}
	}
	if v, ok := o["code"].(string); ok && o["title"] == nil {
		s.secret("invite code", v)
	}
	if v, ok := o["url"].(string); ok {
		s.secret("download ticket", strings.TrimPrefix(v, "/v1/downloads/"))
	}
	if list, ok := o["recovery_codes"].([]any); ok {
		for _, c := range list {
			s.secret("second factor recovery code", c.(string))
		}
	}
}

func (s *server) do(method, path, token string, body any, header ...string) response {
	s.t.Helper()
	r, err := s.send(method, path, token, body, header...)
	if err != nil {
		s.t.Fatalf("%s %s: %v", method, path, err)
	}
	return r
}

// together sends n requests at the same time and returns the answers in order.
func (s *server) together(n int, request func(i int) (response, error)) []response {
	s.t.Helper()
	out := make([]response, n)
	errs := make([]error, n)
	ready := make(chan struct{})
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			<-ready
			out[i], errs[i] = request(i)
		})
	}
	close(ready)
	wg.Wait()
	if err := errors.Join(errs...); err != nil {
		s.t.Fatal(err)
	}
	return out
}

func statuses(rs []response) map[int]int {
	n := map[int]int{}
	for _, r := range rs {
		n[r.status]++
	}
	return n
}

func (r response) want(status int) response {
	r.t.Helper()
	if r.status != status {
		r.t.Fatalf("%s: status %d, want %d: %.400s", r.what, r.status, status, r.body)
	}
	return r
}

func (r response) isProblem(status int, code string) bool {
	return r.status == status && r.json["code"] == code
}

// problem requires an RFC 9457 answer with this status and code.
func (r response) problem(status int, code string) response {
	r.t.Helper()
	if !r.isProblem(status, code) || r.header.Get("Content-Type") != "application/problem+json" ||
		r.json["status"] != float64(status) || r.json["title"] == nil || r.json["type"] == nil {
		r.t.Fatalf("%s: %d %s %.400s, want problem %d %s", r.what, r.status, r.header.Get("Content-Type"), r.body, status, code)
	}
	return r
}

// keys requires exactly these fields in the answer.
func (r response) keys(want ...string) response {
	r.t.Helper()
	got := slices.Sorted(maps.Keys(r.json))
	slices.Sort(want)
	if !slices.Equal(got, want) {
		r.t.Fatalf("%s: fields %v, want %v", r.what, got, want)
	}
	return r
}

func (r response) str(key string) string {
	r.t.Helper()
	v, ok := r.json[key].(string)
	if !ok || v == "" {
		r.t.Fatalf("%s: no %q in %.400s", r.what, key, r.body)
	}
	return v
}

func (r response) items() []obj {
	r.t.Helper()
	list, ok := r.json["items"].([]any)
	if !ok {
		r.t.Fatalf("%s: no items in %.400s", r.what, r.body)
	}
	out := make([]obj, len(list))
	for i, v := range list {
		out[i] = v.(obj)
	}
	return out
}

// ---- authenticator ----

// authenticator is the user's app. It never repeats an interval, which the server would refuse.
type authenticator struct {
	secret string
	last   int64
}

const interval = 30

func currentStep() int64 { return time.Now().Unix() / interval }

func codeAt(t *testing.T, secret string, step int64) string {
	t.Helper()
	code, err := hotp.GenerateCode(secret, uint64(step))
	if err != nil {
		t.Fatal(err)
	}
	return code
}

func waitStep(step int64) {
	time.Sleep(time.Until(time.Unix(step*interval, 0)) + 50*time.Millisecond)
}

// ending reports that the interval is about to turn while a request is on its way.
func ending() bool { return interval-time.Now().Unix()%interval <= 4 }

// settle waits out the end of an interval, so that a few requests fit in the current one.
func settle() {
	if ending() {
		waitStep(currentStep() + 1)
	}
}

// code returns the first code the server should accept, using the tolerance of one interval on
// each side to give up to three codes without waiting.
func (a *authenticator) code(t *testing.T) string {
	t.Helper()
	for {
		now := currentStep()
		step := max(a.last+1, now-1)
		if step == now-1 && ending() {
			step = now
		}
		if step <= now+1 {
			a.last = step
			return codeAt(t, a.secret, step)
		}
		waitStep(step - 1)
	}
}

// wrongCode is a code of an interval that is far from the accepted ones.
func (a *authenticator) wrongCode(t *testing.T) string {
	return codeAt(t, a.secret, currentStep()-1000)
}

// ---- data directory ----

func (s *server) files(sub string) []string {
	var out []string
	// The server may be removing what is being listed: errors are left to the next look.
	_ = filepath.WalkDir(filepath.Join(s.dir, "store", sub), func(path string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			out = append(out, path)
		}
		return nil
	})
	return out
}

// tidy requires n stored blobs and no temporary file left.
func (s *server) tidy(n int) {
	s.t.Helper()
	eventually(s.t, 5*time.Second, fmt.Sprintf("%d blobs and no temporary files", n), func() bool {
		return len(s.files("blobs")) == n && len(s.files("tmp")) == 0
	})
}

// db opens the server's database, which the server may be using.
func (s *server) db() *sql.DB { return openDB(s.t, filepath.Join(s.dir, "filebox.db")) }

func openDB(t *testing.T, path string) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", path+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	return db
}

func (s *server) exec(query string) {
	s.t.Helper()
	db := s.db()
	defer db.Close()
	if _, err := db.Exec(query); err != nil {
		s.t.Fatal(err)
	}
}

func (s *server) count(query string, args ...any) int {
	s.t.Helper()
	db := s.db()
	defer db.Close()
	var n int
	if err := db.QueryRow(query, args...).Scan(&n); err != nil {
		s.t.Fatal(err)
	}
	return n
}

func eventually(t *testing.T, limit time.Duration, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(limit); !ok(); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("not in %v: %s", limit, what)
		}
	}
}

func escape(s string) string { return url.QueryEscape(s) }
