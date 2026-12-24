package httpapi

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"time"

	"github.com/KauaMelchioretto/filebox-backend/internal/app"
	"github.com/KauaMelchioretto/filebox-backend/internal/domain"
)

const defaultInviteHours = 72

// hoursToDuration converts hours to a duration, saturating instead of overflowing, so that
// the use case's range check rejects huge values instead of seeing them wrap around.
func hoursToDuration(hours int) time.Duration {
	const maxHours = math.MaxInt64 / int64(time.Hour)
	switch h := int64(hours); {
	case h > maxHours:
		return math.MaxInt64
	case h < -maxHours:
		return math.MinInt64
	}
	return time.Duration(hours) * time.Hour
}

func optTime(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

func optString(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func (s *server) createInvite(w http.ResponseWriter, r *http.Request, sess domain.Session) {
	var req struct {
		ExpiresInHours *int `json:"expires_in_hours"`
	}
	if err := decodeJSON(w, r, &req, true); err != nil {
		s.fail(w, err)
		return
	}
	hours := defaultInviteHours
	if req.ExpiresInHours != nil {
		hours = *req.ExpiresInHours
	}
	ci, err := s.Admin.CreateInvite(r.Context(), sess, hoursToDuration(hours))
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"id": ci.Invite.ID, "code": ci.Code, "expires_at": ci.Invite.ExpiresAt})
}

func (s *server) listInvites(w http.ResponseWriter, r *http.Request, sess domain.Session) {
	list, err := s.Admin.ListInvites(r.Context(), sess)
	if err != nil {
		s.fail(w, err)
		return
	}
	items := make([]map[string]any, 0, len(list))
	for _, i := range list {
		items = append(items, map[string]any{
			"id": i.Invite.ID, "created_at": i.Invite.CreatedAt, "expires_at": i.Invite.ExpiresAt,
			"used_at": optTime(i.Invite.UsedAt), "used_by_nickname": optString(i.UsedByNickname),
			"revoked_at": optTime(i.Invite.RevokedAt), "suspended": i.Suspended,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *server) revokeInvite(w http.ResponseWriter, r *http.Request, sess domain.Session) {
	if err := s.Admin.RevokeInvite(r.Context(), sess, r.PathValue("id")); err != nil {
		s.fail(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func userItem(u app.AdminUser) map[string]any {
	return map[string]any{
		"id": u.User.ID, "nickname": u.User.Nickname, "role": u.User.Role.OrUser(),
		"created_at": u.User.CreatedAt, "documents": u.Documents, "stored_bytes": u.StoredBytes,
		"max_documents": u.User.MaxDocuments, "status": u.User.Status.OrActive(),
		"mfa_enabled": u.MFAEnabled, "managed_by_environment": u.ManagedByEnv, "pending_files": u.PendingFiles,
	}
}

func (s *server) listUsers(w http.ResponseWriter, r *http.Request, sess domain.Session) {
	list, err := s.Admin.ListUsers(r.Context(), sess)
	if err != nil {
		s.fail(w, err)
		return
	}
	items := make([]map[string]any, 0, len(list))
	for _, u := range list {
		items = append(items, userItem(u))
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *server) patchUser(w http.ResponseWriter, r *http.Request, sess domain.Session) {
	var req struct {
		MaxDocuments json.RawMessage `json:"max_documents"`
	}
	if err := decodeJSON(w, r, &req, false); err != nil {
		s.fail(w, err)
		return
	}
	var maxDocs *int
	switch {
	case req.MaxDocuments == nil:
		s.fail(w, fmt.Errorf("%w: max_documents is required", domain.ErrInvalidInput))
		return
	case !bytes.Equal(req.MaxDocuments, []byte("null")):
		var n int
		if err := json.Unmarshal(req.MaxDocuments, &n); err != nil {
			s.fail(w, fmt.Errorf("%w: max_documents must be an integer or null", domain.ErrInvalidInput))
			return
		}
		maxDocs = &n
	}
	u, err := s.Admin.SetUserQuota(r.Context(), sess, r.PathValue("id"), maxDocs)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, userItem(u))
}
