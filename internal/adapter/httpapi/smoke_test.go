package httpapi_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/KauaMelchioretto/filebox-backend/internal/adapter/blobstore"
	"github.com/KauaMelchioretto/filebox-backend/internal/adapter/compress"
	"github.com/KauaMelchioretto/filebox-backend/internal/adapter/conversion"
	"github.com/KauaMelchioretto/filebox-backend/internal/adapter/crypto"
	"github.com/KauaMelchioretto/filebox-backend/internal/adapter/httpapi"
	"github.com/KauaMelchioretto/filebox-backend/internal/adapter/memstore"
	"github.com/KauaMelchioretto/filebox-backend/internal/adapter/sqlite"
	"github.com/KauaMelchioretto/filebox-backend/internal/app"
)

type client struct {
	t    *testing.T
	base string
}

func (c client) do(method, path, token string, body io.Reader, hdr map[string]string) (*http.Response, []byte) {
	c.t.Helper()
	req, err := http.NewRequest(method, c.base+path, body)
	if err != nil {
		c.t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	// Transport must not transparently decode zstd/gzip; we set Accept-Encoding ourselves.
	if _, ok := hdr["Accept-Encoding"]; !ok {
		req.Header.Set("Accept-Encoding", "identity")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, b
}

func (c client) json(method, path, token string, in any, wantStatus int, out any) {
	c.t.Helper()
	var body io.Reader
	if in != nil {
		b, _ := json.Marshal(in)
		body = bytes.NewReader(b)
	}
	resp, b := c.do(method, path, token, body, map[string]string{"Content-Type": "application/json"})
	if resp.StatusCode != wantStatus {
		c.t.Fatalf("%s %s: status %d, want %d: %s", method, path, resp.StatusCode, wantStatus, b)
	}
	if out != nil {
		if err := json.Unmarshal(b, out); err != nil {
			c.t.Fatalf("%s %s: decode %q: %v", method, path, b, err)
		}
	}
}

func newServer(t *testing.T) *httptest.Server {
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
	clock := app.SystemClock{}
	params := crypto.Argon2Params{MemoryKiB: 64, Time: 1, Threads: 1}
	docsRepo := sqlite.NewDocumentRepo(db)
	limits := app.Limits{ChunkSize: 16, UploadTTL: time.Minute, TicketTTL: time.Minute, DefaultMaxDocuments: 10}
	users := sqlite.NewUserRepo(db)
	sessions := memstore.NewSessionStore(clock, time.Hour)
	auth := &app.AuthService{
		Users:    users,
		Hasher:   crypto.NewPasswordHasher(params),
		Keys:     crypto.NewKeyManager(params),
		Sessions: sessions,
		Clock:    clock,
		Config:   app.AuthConfig{SessionMaxAge: time.Hour},
	}
	docs := &app.DocumentService{
		Docs: docsRepo, Blobs: blobs, Sealer: crypto.NewSealer(),
		Compressor: compress.New(compress.Options{}),
		Tickets:    memstore.NewTicketStore(clock), Clock: clock, Limits: limits, Users: users,
	}
	if err := auth.EnsureAdmin(t.Context(), adminNick, adminPassword); err != nil {
		t.Fatal(err)
	}
	conversions := app.NewConversionService(docs, sqlite.NewConversionRepo(db), sessions, conversion.Engine{})
	done := make(chan error, 1)
	go func() { done <- conversions.Run(t.Context()) }()
	t.Cleanup(func() {
		if err := <-done; err != nil && !errors.Is(err, context.Canceled) {
			t.Error(err)
		}
	})
	h := httpapi.NewHandler(httpapi.Deps{
		Conversions: conversions,
		Auth:        auth, Docs: docs,
		Admin:   &app.AdminService{Users: users, Invites: sqlite.NewInviteRepo(db), Docs: docsRepo, Clock: clock},
		Uploads: &app.UploadService{Documents: docs, Clock: clock, Limits: limits},
		Ready:   docsRepo.Ping,
	})
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return srv
}

const (
	adminNick     = "root"
	adminPassword = "admin password"
)

// signIn logs nick in with password.
func (c client) signIn(nick, password string) string {
	c.t.Helper()
	var tok struct {
		AccessToken string `json:"access_token"`
	}
	c.json("POST", "/v1/auth/login", "", map[string]string{"nickname": nick, "password": password}, 200, &tok)
	return tok.AccessToken
}

// invite creates an invite as the admin and returns its code.
func (c client) invite(admin string) (id, code string) {
	c.t.Helper()
	var inv struct {
		ID   string `json:"id"`
		Code string `json:"code"`
	}
	c.json("POST", "/v1/admin/invites", admin, map[string]int{"expires_in_hours": 1}, 201, &inv)
	return inv.ID, inv.Code
}

func TestSmoke(t *testing.T) {
	c := client{t: t, base: newServer(t).URL}
	admin := c.signIn(adminNick, adminPassword)

	login := func(nick string) string {
		_, code := c.invite(admin)
		c.json("POST", "/v1/auth/register", "", map[string]string{"nickname": nick, "password": "correct horse", "invite_code": code}, 201, nil)
		return c.signIn(nick, "correct horse")
	}
	a, b := login("alice"), login("bob")

	// Single-shot upload.
	content := []byte(strings.Repeat("hello filebox ", 100))
	sum := sha256.Sum256(content)
	wantSum := hex.EncodeToString(sum[:])
	resp, body := c.do("POST", "/v1/documents?name=h%C3%A9llo.txt", a, bytes.NewReader(content),
		map[string]string{"Content-Type": "text/plain", "X-Content-SHA256": wantSum})
	if resp.StatusCode != 201 {
		t.Fatalf("upload: %d %s", resp.StatusCode, body)
	}
	var doc struct {
		ID     string `json:"id"`
		Size   int64  `json:"size"`
		SHA256 string `json:"sha256"`
	}
	json.Unmarshal(body, &doc)
	if doc.Size != int64(len(content)) || doc.SHA256 != wantSum {
		t.Fatalf("unexpected document %+v", doc)
	}

	// List.
	var list struct {
		Items []struct{ ID string } `json:"items"`
	}
	c.json("GET", "/v1/documents", a, nil, 200, &list)
	if len(list.Items) != 1 || list.Items[0].ID != doc.ID {
		t.Fatalf("list: %+v", list)
	}

	// Download: identity.
	resp, body = c.do("GET", "/v1/documents/"+doc.ID+"/content", a, nil, nil)
	if resp.StatusCode != 200 || !bytes.Equal(body, content) || resp.Header.Get("Content-Encoding") != "" {
		t.Fatalf("identity download: %d enc=%q len=%d", resp.StatusCode, resp.Header.Get("Content-Encoding"), len(body))
	}
	if resp.Header.Get("X-Content-SHA256") != wantSum || !strings.Contains(resp.Header.Get("Content-Disposition"), "filename*=UTF-8''h%C3%A9llo.txt") {
		t.Fatalf("headers: %v", resp.Header)
	}

	// Download: zstd as stored.
	resp, body = c.do("GET", "/v1/documents/"+doc.ID+"/content", a, nil, map[string]string{"Accept-Encoding": "zstd"})
	if resp.StatusCode != 200 || resp.Header.Get("Content-Encoding") != "zstd" {
		t.Fatalf("zstd download: %d enc=%q", resp.StatusCode, resp.Header.Get("Content-Encoding"))
	}
	zr, err := compress.New(compress.Options{}).NewZstdReader(bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if plain, _ := io.ReadAll(zr); !bytes.Equal(plain, content) {
		t.Fatal("zstd body does not decode to the original")
	}

	// Ticket download (no auth header).
	var tk struct {
		URL string `json:"url"`
	}
	c.json("POST", "/v1/documents/"+doc.ID+"/download-ticket", a, nil, 201, &tk)
	resp, body = c.do("GET", tk.URL, "", nil, nil)
	if resp.StatusCode != 200 || !bytes.Equal(body, content) {
		t.Fatalf("ticket download: %d", resp.StatusCode)
	}
	if resp, _ = c.do("GET", tk.URL, "", nil, nil); resp.StatusCode != 404 {
		t.Fatalf("ticket reuse: %d, want 404", resp.StatusCode)
	}

	// Chunked upload: 2 chunks of the 16-byte chunk size.
	big := []byte("0123456789abcdef" + "ghij")
	var up struct {
		ID        string `json:"id"`
		ChunkSize int    `json:"chunk_size"`
	}
	c.json("POST", "/v1/uploads", a, map[string]any{"name": "big.bin"}, 201, &up)
	for i, part := range [][]byte{big[:up.ChunkSize], big[up.ChunkSize:]} {
		resp, body = c.do("PUT", "/v1/uploads/"+up.ID+"/chunks/"+string(rune('0'+i)), a, bytes.NewReader(part), nil)
		if resp.StatusCode != 200 {
			t.Fatalf("chunk %d: %d %s", i, resp.StatusCode, body)
		}
	}
	var doc2 struct {
		ID   string `json:"id"`
		Size int64  `json:"size"`
	}
	c.json("POST", "/v1/uploads/"+up.ID+"/complete", a, nil, 201, &doc2)
	if doc2.Size != int64(len(big)) {
		t.Fatalf("chunked size %d", doc2.Size)
	}

	// Another user cannot see the document.
	if resp, _ = c.do("GET", "/v1/documents/"+doc.ID, b, nil, nil); resp.StatusCode != 404 {
		t.Fatalf("cross-user get: %d, want 404", resp.StatusCode)
	}
	if resp, _ = c.do("GET", "/v1/documents/"+doc.ID+"/content", b, nil, nil); resp.StatusCode != 404 {
		t.Fatalf("cross-user content: %d, want 404", resp.StatusCode)
	}

	// Delete, then 404.
	c.json("DELETE", "/v1/documents/"+doc.ID, a, nil, 204, nil)
	if resp, _ = c.do("GET", "/v1/documents/"+doc.ID, a, nil, nil); resp.StatusCode != 404 {
		t.Fatalf("get after delete: %d, want 404", resp.StatusCode)
	}
}
