// Package httpapi exposes the Filebox use cases over HTTP (see api/openapi.yaml).
package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/KauaMelchioretto/filebox-backend/internal/app"
	"github.com/KauaMelchioretto/filebox-backend/internal/domain"
)

const maxJSONBody = 1 << 20

// Deps are the use cases and settings the handler needs.
type Deps struct {
	Auth        *app.AuthService
	Docs        *app.DocumentService
	Uploads     *app.UploadService
	Conversions *app.ConversionService
	Admin       *app.AdminService
	// Ready reports readiness (database reachable); nil means always ready.
	Ready       func(ctx context.Context) error
	CORSOrigins []string // allowed origins; "*" allows any
	// RateLimit wraps the routes inside the CORS layer, so its 429 carries the CORS headers
	// and preflights do not reach it; nil means no limit.
	RateLimit func(http.Handler) http.Handler
	Logger    *slog.Logger
}

type server struct {
	Deps
	log *slog.Logger
}

type authed func(w http.ResponseWriter, r *http.Request, sess domain.Session)

// NewHandler builds the HTTP handler for every path of the OpenAPI contract.
func NewHandler(d Deps) http.Handler {
	s := &server{Deps: d, log: d.Logger}
	if s.log == nil {
		s.log = slog.Default()
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	mux.HandleFunc("GET /readyz", s.ready)
	mux.HandleFunc("POST /v1/auth/register", s.register)
	mux.HandleFunc("POST /v1/auth/login", s.login)
	mux.HandleFunc("POST /v1/auth/logout", s.auth(s.logout))
	mux.HandleFunc("POST /v1/auth/recover", s.recoverAccount)
	mux.HandleFunc("GET /v1/me", s.auth(s.me))
	mux.HandleFunc("POST /v1/me/password", s.auth(s.changePassword))
	mux.HandleFunc("POST /v1/me/recovery-key", s.auth(s.createRecoveryKey))

	mux.HandleFunc("GET /v1/documents", s.auth(s.listDocs))
	mux.HandleFunc("POST /v1/documents", s.auth(s.uploadDoc))
	mux.HandleFunc("GET /v1/documents/{id}", s.auth(s.getDoc))
	mux.HandleFunc("DELETE /v1/documents/{id}", s.auth(s.deleteDoc))
	mux.HandleFunc("GET /v1/documents/{id}/content", s.auth(s.content))
	mux.HandleFunc("POST /v1/documents/{id}/download-ticket", s.auth(s.ticket))
	mux.HandleFunc("GET /v1/documents/{id}/conversions", s.auth(s.conversionTargets))
	mux.HandleFunc("POST /v1/documents/{id}/conversions", s.auth(s.createConversion))
	mux.HandleFunc("GET /v1/conversions/{id}", s.auth(s.getConversion))
	mux.HandleFunc("GET /v1/convert/formats", s.auth(s.conversionFormats))
	mux.HandleFunc("POST /v1/convert", s.auth(s.convertDirect))
	mux.HandleFunc("GET /v1/downloads/{ticket}", s.downloadTicket)

	mux.HandleFunc("POST /v1/admin/invites", s.auth(s.createInvite))
	mux.HandleFunc("GET /v1/admin/invites", s.auth(s.listInvites))
	mux.HandleFunc("DELETE /v1/admin/invites/{id}", s.auth(s.revokeInvite))
	mux.HandleFunc("GET /v1/admin/users", s.auth(s.listUsers))
	mux.HandleFunc("PATCH /v1/admin/users/{id}", s.auth(s.patchUser))

	mux.HandleFunc("POST /v1/uploads", s.auth(s.createUpload))
	mux.HandleFunc("GET /v1/uploads/{id}", s.auth(s.getUpload))
	mux.HandleFunc("DELETE /v1/uploads/{id}", s.auth(s.abortUpload))
	mux.HandleFunc("PUT /v1/uploads/{id}/chunks/{index}", s.auth(s.putChunk))
	mux.HandleFunc("POST /v1/uploads/{id}/complete", s.auth(s.completeUpload))

	s.mfaRoutes(mux)
	s.accountRoutes(mux)
	s.sheetRoutes(mux)

	var routes http.Handler = mux
	if s.RateLimit != nil {
		routes = s.RateLimit(mux)
	}
	return s.recoverer(s.cors(routes))
}

// ---- middleware ----

func (s *server) recoverer(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if v := recover(); v != nil && v != http.ErrAbortHandler {
				s.log.Error("panic", "panic", fmt.Sprint(v), "path", r.URL.Path)
				writeProblem(w, http.StatusInternalServerError, "internal", "internal error", "")
			} else if v == http.ErrAbortHandler {
				panic(v)
			}
		}()
		next.ServeHTTP(w, r)
	})
}

func (s *server) cors(next http.Handler) http.Handler {
	allowed := map[string]bool{}
	for _, o := range s.CORSOrigins {
		if o = strings.TrimSpace(o); o != "" {
			allowed[o] = true
		}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if origin != "" && (allowed[origin] || allowed["*"]) {
			h := w.Header()
			h.Add("Vary", "Origin")
			h.Set("Access-Control-Allow-Origin", origin)
			h.Set("Access-Control-Expose-Headers", "Content-Disposition, Content-Encoding, Content-Length, X-Content-SHA256, Retry-After, Location, X-Request-ID, X-Conversion-Warnings")
			// Only a real preflight is answered here, before the rate limit. Any other OPTIONS
			// goes on to the limiter and the router.
			if r.Method == http.MethodOptions && r.Header.Get("Access-Control-Request-Method") != "" {
				h.Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
				h.Set("Access-Control-Allow-Headers", "Authorization, Content-Type, Content-Encoding, X-Content-SHA256, X-Chunk-SHA256")
				h.Set("Access-Control-Max-Age", "600")
				w.WriteHeader(http.StatusNoContent)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func bearer(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if len(h) > 7 && strings.EqualFold(h[:7], "bearer ") {
		return strings.TrimSpace(h[7:])
	}
	return ""
}

func (s *server) auth(next authed) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tok := bearer(r)
		if tok == "" {
			s.fail(w, domain.ErrUnauthorized)
			return
		}
		sess, err := s.Auth.Authenticate(r.Context(), tok)
		if err != nil {
			s.fail(w, err)
			return
		}
		// The session store hands out a copy of the DEK (app.SessionStore.Get); work that
		// outlives the request (resumable uploads, tickets) keeps its own copy.
		defer clear(sess.DEK)
		next(w, r, sess)
	}
}

// ---- handlers ----

func (s *server) ready(w http.ResponseWriter, r *http.Request) {
	if s.Ready != nil {
		if err := s.Ready(r.Context()); err != nil {
			s.log.Warn("not ready", "err", err)
			writeProblem(w, http.StatusServiceUnavailable, "not_ready", "not ready", "")
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

type credentials struct {
	Nickname string `json:"nickname"`
	Password string `json:"password"`
}

type registerRequest struct {
	Nickname   string `json:"nickname"`
	Password   string `json:"password"`
	InviteCode string `json:"invite_code"`
}

func (s *server) register(w http.ResponseWriter, r *http.Request) {
	var c registerRequest
	if err := decodeJSON(w, r, &c, false); err != nil {
		s.fail(w, err)
		return
	}
	u, err := s.Auth.Register(r.Context(), c.Nickname, c.Password, c.InviteCode)
	if err != nil {
		s.fail(w, err)
		return
	}
	out := map[string]any{
		"id": u.ID, "nickname": u.Nickname, "role": u.Role.OrUser(), "created_at": u.CreatedAt,
		"recovery_key": u.RecoveryKey, "status": "registered",
	}
	if u.EnrollmentRequired {
		out["status"] = app.LoginEnrollmentRequired
		if u.Challenge.ChallengeToken != "" {
			out["challenge_token"] = u.Challenge.ChallengeToken
			out["expires_in"] = seconds(u.Challenge.ExpiresIn)
		}
	}
	writeJSON(w, http.StatusCreated, out)
}

type recoverRequest struct {
	Nickname    string `json:"nickname"`
	RecoveryKey string `json:"recovery_key"`
	NewPassword string `json:"new_password"`
}

func (s *server) recoverAccount(w http.ResponseWriter, r *http.Request) {
	var c recoverRequest
	if err := decodeJSON(w, r, &c, false); err != nil {
		s.fail(w, err)
		return
	}
	key, err := s.Auth.Recover(r.Context(), c.Nickname, c.RecoveryKey, c.NewPassword)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"recovery_key": key})
}

type passwordChange struct {
	CurrentPassword string `json:"current_password"`
	NewPassword     string `json:"new_password"`
	Code            string `json:"code"`
}

func (s *server) changePassword(w http.ResponseWriter, r *http.Request, sess domain.Session) {
	var c passwordChange
	if err := decodeJSON(w, r, &c, false); err != nil {
		s.fail(w, err)
		return
	}
	if err := s.Auth.ChangePassword(r.Context(), sess, bearer(r), c.CurrentPassword, c.NewPassword, c.Code); err != nil {
		s.fail(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *server) createRecoveryKey(w http.ResponseWriter, r *http.Request, sess domain.Session) {
	var c passwordConfirmation
	if err := decodeJSON(w, r, &c, false); err != nil {
		s.fail(w, err)
		return
	}
	key, err := s.Auth.RegenerateRecoveryKey(r.Context(), sess, bearer(r), c.Password, c.Code)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]string{"recovery_key": key})
}

func (s *server) login(w http.ResponseWriter, r *http.Request) {
	var c credentials
	if err := decodeJSON(w, r, &c, false); err != nil {
		s.fail(w, err)
		return
	}
	res, err := s.Auth.Login(r.Context(), c.Nickname, c.Password)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, loginJSON(res))
}

func (s *server) logout(w http.ResponseWriter, r *http.Request, _ domain.Session) {
	s.Auth.Logout(r.Context(), bearer(r))
	w.WriteHeader(http.StatusNoContent)
}

func (s *server) me(w http.ResponseWriter, r *http.Request, sess domain.Session) {
	u, err := s.Auth.Users.GetByID(r.Context(), sess.UserID)
	if err != nil {
		s.fail(w, err)
		return
	}
	mfa, err := s.Auth.MFAState(r.Context(), u)
	if err != nil {
		s.fail(w, err)
		return
	}
	us, err := s.Docs.Usage(r.Context(), sess)
	if err != nil {
		s.fail(w, err)
		return
	}
	limit, unlimited, err := s.Docs.DocumentLimit(r.Context(), sess)
	if err != nil {
		s.fail(w, err)
		return
	}
	var maxDocs *int
	if !unlimited {
		maxDocs = &limit
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"id": u.ID, "nickname": u.Nickname, "created_at": u.CreatedAt,
		"role": u.Role.OrUser(), "max_documents": maxDocs, "mfa": mfaStateJSON(mfa),
		"usage": map[string]int64{
			"documents": us.Documents, "original_bytes": us.OriginalBytes,
			"stored_bytes": us.StoredBytes, "quota_bytes": us.QuotaBytes,
		},
	})
}

func docJSON(d domain.DocumentView) map[string]any {
	return map[string]any{
		"id": d.ID, "name": d.Name, "mime_type": d.MimeType, "size": d.Size,
		"stored_size": d.StoredSize, "sha256": d.SHA256, "created_at": d.CreatedAt,
		"deduplicated": d.Deduplicated,
	}
}

func (s *server) listDocs(w http.ResponseWriter, r *http.Request, sess domain.Session) {
	docs, err := s.Docs.List(r.Context(), sess)
	if err != nil {
		s.fail(w, err)
		return
	}
	items := make([]map[string]any, 0, len(docs))
	for _, d := range docs {
		items = append(items, docJSON(d))
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func parseEncoding(h string) (domain.Encoding, error) {
	if strings.TrimSpace(h) == "" {
		return domain.EncodingIdentity, nil
	}
	return domain.ParseEncoding(strings.ToLower(strings.TrimSpace(h)))
}

func (s *server) uploadDoc(w http.ResponseWriter, r *http.Request, sess domain.Session) {
	enc, err := parseEncoding(r.Header.Get("Content-Encoding"))
	if err != nil {
		s.fail(w, err)
		return
	}
	in := app.UploadInput{
		Name:     r.URL.Query().Get("name"),
		MimeType: r.Header.Get("Content-Type"),
		Encoding: enc,
		Size:     -1,
		SHA256:   r.Header.Get("X-Content-SHA256"),
	}
	v, err := s.Docs.Upload(r.Context(), sess, in, r.Body)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, docJSON(v))
}

// id returns the validated path id, or writes 404 and returns false.
func (s *server) id(w http.ResponseWriter, r *http.Request) (string, bool) {
	id := r.PathValue("id")
	if !domain.ValidID(id) {
		s.fail(w, domain.ErrNotFound)
		return "", false
	}
	return id, true
}

func (s *server) getDoc(w http.ResponseWriter, r *http.Request, sess domain.Session) {
	id, ok := s.id(w, r)
	if !ok {
		return
	}
	v, err := s.Docs.Get(r.Context(), sess, id)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, docJSON(v))
}

func (s *server) deleteDoc(w http.ResponseWriter, r *http.Request, sess domain.Session) {
	id, ok := s.id(w, r)
	if !ok {
		return
	}
	if err := s.Docs.Delete(r.Context(), sess, id); err != nil {
		s.fail(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func acceptsZstd(r *http.Request) bool {
	return strings.Contains(strings.ToLower(r.Header.Get("Accept-Encoding")), "zstd")
}

func (s *server) content(w http.ResponseWriter, r *http.Request, sess domain.Session) {
	id, ok := s.id(w, r)
	if !ok {
		return
	}
	c, err := s.Docs.Open(r.Context(), sess, id, acceptsZstd(r))
	if err != nil {
		s.fail(w, err)
		return
	}
	s.sendContent(w, c)
}

func (s *server) ticket(w http.ResponseWriter, r *http.Request, sess domain.Session) {
	id, ok := s.id(w, r)
	if !ok {
		return
	}
	t, exp, err := s.Docs.CreateTicket(r.Context(), sess, id)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"url": "/v1/downloads/" + url.PathEscape(t), "expires_at": exp})
}

func (s *server) downloadTicket(w http.ResponseWriter, r *http.Request) {
	c, err := s.Docs.OpenTicket(r.Context(), r.PathValue("ticket"), acceptsZstd(r))
	if err != nil {
		s.fail(w, err)
		return
	}
	s.sendContent(w, c)
}

func (s *server) sendContent(w http.ResponseWriter, c app.Content) {
	defer c.Body.Close()
	h := w.Header()
	h.Set("Content-Type", "application/octet-stream")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cache-Control", "no-store")
	h.Set("Vary", "Accept-Encoding")
	h.Set("Content-Disposition", contentDisposition(c.Document.Name))
	h.Set("X-Content-SHA256", c.Document.SHA256)
	if c.Encoding == domain.EncodingZstd {
		h.Set("Content-Encoding", "zstd")
	}
	h.Set("Content-Length", strconv.FormatInt(c.Length, 10))
	w.WriteHeader(http.StatusOK)
	if _, err := io.Copy(w, c.Body); err != nil {
		// Headers are sent; abort the connection so the client sees a truncated body.
		s.log.Warn("download interrupted", "err", err)
		panic(http.ErrAbortHandler)
	}
}

func contentDisposition(name string) string {
	fallback := strings.Map(func(r rune) rune {
		if r < 0x20 || r > 0x7e || r == '"' || r == '\\' || r == '%' {
			return '_'
		}
		return r
	}, name)
	enc := strings.ReplaceAll(url.QueryEscape(name), "+", "%20")
	return `attachment; filename="` + fallback + `"; filename*=UTF-8''` + enc
}

// ---- resumable uploads ----

func uploadJSON(u app.UploadState) map[string]any {
	return map[string]any{
		"id": u.ID, "chunk_size": u.ChunkSize, "next_index": u.NextIndex,
		"received_bytes": u.ReceivedBytes, "expires_at": u.ExpiresAt,
	}
}

func (s *server) createUpload(w http.ResponseWriter, r *http.Request, sess domain.Session) {
	var req struct {
		Name     string `json:"name"`
		MimeType string `json:"mime_type"`
		Size     *int64 `json:"size"`
		Encoding string `json:"encoding"`
	}
	if err := decodeJSON(w, r, &req, false); err != nil {
		s.fail(w, err)
		return
	}
	enc, err := parseEncoding(req.Encoding)
	if err != nil {
		s.fail(w, err)
		return
	}
	in := app.UploadInput{Name: req.Name, MimeType: req.MimeType, Encoding: enc, Size: -1}
	if req.Size != nil {
		if *req.Size < 0 {
			s.fail(w, fmt.Errorf("%w: size must be >= 0", domain.ErrInvalidInput))
			return
		}
		in.Size = *req.Size
	}
	st, err := s.Uploads.Create(r.Context(), sess, in)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, uploadJSON(st))
}

func (s *server) getUpload(w http.ResponseWriter, r *http.Request, sess domain.Session) {
	id, ok := s.id(w, r)
	if !ok {
		return
	}
	st, err := s.Uploads.State(r.Context(), sess, id)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, uploadJSON(st))
}

func (s *server) abortUpload(w http.ResponseWriter, r *http.Request, sess domain.Session) {
	id, ok := s.id(w, r)
	if !ok {
		return
	}
	if err := s.Uploads.Abort(r.Context(), sess, id); err != nil {
		s.fail(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *server) putChunk(w http.ResponseWriter, r *http.Request, sess domain.Session) {
	id, ok := s.id(w, r)
	if !ok {
		return
	}
	idx, err := strconv.Atoi(r.PathValue("index"))
	if err != nil || idx < 0 {
		s.fail(w, fmt.Errorf("%w: invalid chunk index", domain.ErrInvalidInput))
		return
	}
	st, err := s.Uploads.PutChunk(r.Context(), sess, id, idx, r.Header.Get("X-Chunk-SHA256"), r.Body)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, uploadJSON(st))
}

func (s *server) completeUpload(w http.ResponseWriter, r *http.Request, sess domain.Session) {
	id, ok := s.id(w, r)
	if !ok {
		return
	}
	var req struct {
		SHA256 string `json:"sha256"`
	}
	if err := decodeJSON(w, r, &req, true); err != nil {
		s.fail(w, err)
		return
	}
	v, err := s.Uploads.Complete(r.Context(), sess, id, req.SHA256)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, docJSON(v))
}

// ---- JSON and errors ----

func decodeJSON(w http.ResponseWriter, r *http.Request, v any, allowEmpty bool) error {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxJSONBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		if errors.Is(err, io.EOF) && allowEmpty {
			return nil
		}
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return domain.ErrPayloadTooLarge
		}
		return fmt.Errorf("%w: malformed JSON body", domain.ErrInvalidInput)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return fmt.Errorf("%w: unexpected data after JSON body", domain.ErrInvalidInput)
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeProblem(w http.ResponseWriter, status int, code, title, detail string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"type": "about:blank", "title": title, "status": status, "code": code, "detail": detail,
	})
}

func (s *server) fail(w http.ResponseWriter, err error) {
	var status int
	var code string
	if st, c, ok := accountProblem(err); ok {
		writeProblem(w, st, c, http.StatusText(st), err.Error())
		return
	}
	switch {
	case errors.Is(err, domain.ErrInvalidInput):
		status, code = http.StatusBadRequest, "invalid_request"
	case errors.Is(err, domain.ErrInvalidCredentials):
		status, code = http.StatusUnauthorized, "invalid_credentials"
	case errors.Is(err, domain.ErrUnauthorized):
		status, code = http.StatusUnauthorized, "unauthorized"
	case errors.Is(err, domain.ErrForbidden):
		status, code = http.StatusForbidden, "forbidden"
	case errors.Is(err, domain.ErrInvalidInvite):
		status, code = http.StatusBadRequest, "invalid_invite"
	case errors.Is(err, domain.ErrNotFound):
		status, code = http.StatusNotFound, "not_found"
	case errors.Is(err, domain.ErrNicknameTaken):
		status, code = http.StatusConflict, "nickname_taken"
	case errors.Is(err, domain.ErrOutOfOrder):
		status, code = http.StatusConflict, "out_of_order"
	case errors.Is(err, domain.ErrPayloadTooLarge):
		status, code = http.StatusRequestEntityTooLarge, "payload_too_large"
	case errors.Is(err, domain.ErrUnsupportedEncoding):
		status, code = http.StatusUnsupportedMediaType, "unsupported_encoding"
	case errors.Is(err, domain.ErrChecksumMismatch):
		status, code = http.StatusUnprocessableEntity, "checksum_mismatch"
	case errors.Is(err, domain.ErrTooManyAttempts):
		status, code = http.StatusTooManyRequests, "too_many_attempts"
		var ra *domain.RetryAfterError
		if errors.As(err, &ra) {
			secs := int((ra.After + time.Second - 1) / time.Second)
			w.Header().Set("Retry-After", strconv.Itoa(max(secs, 1)))
		}
	case errors.Is(err, domain.ErrTooManyUploads):
		status, code = http.StatusTooManyRequests, "too_many_uploads"
	case errors.Is(err, domain.ErrConversionQueueFull):
		status, code = http.StatusTooManyRequests, "conversion_queue_full"
	case errors.Is(err, domain.ErrUnsupportedConversion):
		status, code = http.StatusUnprocessableEntity, "unsupported_conversion"
	case errors.Is(err, domain.ErrConverterNotConfigured):
		status, code = http.StatusUnprocessableEntity, converterNotConfigured
	case errors.Is(err, domain.ErrInsufficientStorage):
		status, code = http.StatusInsufficientStorage, "insufficient_storage"
	case errors.Is(err, domain.ErrQuotaExceeded):
		status, code = http.StatusInsufficientStorage, "quota_exceeded"
	default:
		s.log.Error("request failed", "err", err)
		writeProblem(w, http.StatusInternalServerError, "internal", http.StatusText(http.StatusInternalServerError), "internal error")
		return
	}
	writeProblem(w, status, code, http.StatusText(status), err.Error())
}
