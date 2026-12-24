package httpapi

import (
	"errors"
	"net/http"
	"strings"

	"github.com/KauaMelchioretto/filebox-backend/internal/app"
	"github.com/KauaMelchioretto/filebox-backend/internal/domain"
)

const requestIDHeader = "X-Request-ID"

// accountRoutes registers the account administration routes.
func (s *server) accountRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /v1/admin/users/{id}", s.auth(s.getUser))
	mux.HandleFunc("POST /v1/admin/users/{id}/deactivate", s.auth(s.deactivateUser))
	mux.HandleFunc("POST /v1/admin/users/{id}/activate", s.auth(s.activateUser))
	mux.HandleFunc("POST /v1/admin/users/{id}/deletion", s.auth(s.deleteUser))
	mux.HandleFunc("GET /v1/admin/users/{id}/documents", s.auth(s.listUserDocuments))
	mux.HandleFunc("DELETE /v1/admin/users/{id}/documents/{document_id}", s.auth(s.deleteUserDocument))

	// Every administrative answer is correlated, also the 401 and 429 written before a handler
	// runs, so this wraps the rate limit too.
	limit := s.RateLimit
	s.RateLimit = func(next http.Handler) http.Handler {
		if limit != nil {
			next = limit(next)
		}
		return correlate(next)
	}
}

// correlate gives each administrative request an id, never taken from the client, in the
// X-Request-ID header and in the audit trail.
func correlate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/v1/admin/") {
			id := domain.NewID()
			w.Header().Set(requestIDHeader, id)
			r = r.WithContext(app.WithCorrelationID(r.Context(), id))
		}
		next.ServeHTTP(w, r)
	})
}

func (s *server) getUser(w http.ResponseWriter, r *http.Request, sess domain.Session) {
	u, err := s.Admin.GetUser(r.Context(), sess, r.PathValue("id"))
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, userItem(u))
}

func (s *server) deactivateUser(w http.ResponseWriter, r *http.Request, sess domain.Session) {
	u, err := s.Admin.Deactivate(r.Context(), sess, r.PathValue("id"))
	if err != nil {
		s.refuse(w, r, sess, domain.AuditUserDeactivate, err)
		return
	}
	writeJSON(w, http.StatusOK, userItem(u))
}

func (s *server) activateUser(w http.ResponseWriter, r *http.Request, sess domain.Session) {
	u, err := s.Admin.Activate(r.Context(), sess, r.PathValue("id"))
	if err != nil {
		s.refuse(w, r, sess, domain.AuditUserActivate, err)
		return
	}
	writeJSON(w, http.StatusOK, userItem(u))
}

func (s *server) deleteUser(w http.ResponseWriter, r *http.Request, sess domain.Session) {
	var req struct {
		ConfirmNickname string `json:"confirm_nickname"`
	}
	bad := decodeJSON(w, r, &req, false)
	if bad == nil && req.ConfirmNickname == "" {
		bad = missing("confirm_nickname")
	}
	if bad != nil {
		// No nickname is empty, so this confirms nothing. The use case still runs, because its
		// other refusals come before a bad body.
		req.ConfirmNickname = ""
	}
	u, err := s.Admin.DeleteUser(r.Context(), sess, r.PathValue("id"), req.ConfirmNickname)
	if bad != nil && errors.Is(err, domain.ErrConfirmationMismatch) {
		err = bad
	}
	if err != nil {
		s.refuse(w, r, sess, domain.AuditUserDelete, err)
		return
	}
	writeJSON(w, http.StatusAccepted, userItem(u))
}

func (s *server) listUserDocuments(w http.ResponseWriter, r *http.Request, sess domain.Session) {
	docs, err := s.Admin.ListDocuments(r.Context(), sess, r.PathValue("id"))
	if err != nil {
		s.fail(w, err)
		return
	}
	items := make([]map[string]any, 0, len(docs))
	for _, d := range docs {
		items = append(items, map[string]any{
			"id": d.ID, "owner_id": d.OwnerID, "size": d.Size, "stored_size": d.StoredSize,
			"created_at": d.CreatedAt, "shared": d.Shared,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *server) deleteUserDocument(w http.ResponseWriter, r *http.Request, sess domain.Session) {
	if err := s.Admin.DeleteDocument(r.Context(), sess, r.PathValue("id"), r.PathValue("document_id")); err != nil {
		s.refuse(w, r, sess, domain.AuditDocumentDelete, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// refuse answers err after auditing that action did not happen. A failure to audit does not
// change the answer.
func (s *server) refuse(w http.ResponseWriter, r *http.Request, sess domain.Session, action string, err error) {
	code := auditCode(err)
	if aerr := s.Admin.AuditRefusal(r.Context(), sess, action, r.PathValue("id"), r.PathValue("document_id"), code); aerr != nil {
		s.log.Error("refusal not audited", "request_id", w.Header().Get(requestIDHeader), "action", action, "result", code, "err", aerr)
	}
	s.fail(w, err)
}

// auditCode is the problem code fail answers with for the errors of account administration.
func auditCode(err error) string {
	if _, code, ok := accountProblem(err); ok {
		return code
	}
	switch {
	case errors.Is(err, domain.ErrInvalidInput):
		return "invalid_request"
	case errors.Is(err, domain.ErrUnauthorized):
		return "unauthorized"
	case errors.Is(err, domain.ErrForbidden):
		return "forbidden"
	case errors.Is(err, domain.ErrNotFound):
		return "not_found"
	case errors.Is(err, domain.ErrPayloadTooLarge):
		return "payload_too_large"
	}
	return "internal"
}
