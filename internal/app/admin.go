package app

import (
	"context"
	"fmt"
	"time"

	"github.com/KauaMelchioretto/filebox-backend/internal/domain"
)

const (
	minInviteTTL = time.Hour
	maxInviteTTL = 720 * time.Hour
)

// AdminService manages invites and user limits. Every method returns domain.ErrForbidden
// unless the session's role is admin.
type AdminService struct {
	Users   UserRepository
	Invites InviteRepository
	Docs    DocumentRepository
	Clock   Clock
}

func requireAdmin(sess domain.Session) error {
	if sess.Role != domain.RoleAdmin {
		return domain.ErrForbidden
	}
	return nil
}

// CreateInvite creates an invite valid for ttl (1 h to 720 h). The code is returned only here.
// Errors: domain.ErrForbidden, domain.ErrInvalidInput.
func (s *AdminService) CreateInvite(ctx context.Context, sess domain.Session, ttl time.Duration) (CreatedInvite, error) {
	if err := requireAdmin(sess); err != nil {
		return CreatedInvite{}, err
	}
	if ttl < minInviteTTL || ttl > maxInviteTTL {
		return CreatedInvite{}, fmt.Errorf("%w: expires_in_hours must be 1-720", domain.ErrInvalidInput)
	}
	code, hash := domain.NewInviteCode()
	now := clockNow(s.Clock)
	inv := domain.Invite{
		ID:        domain.NewID(),
		CodeHash:  hash,
		CreatedBy: sess.UserID,
		CreatedAt: now,
		ExpiresAt: now.Add(ttl),
	}
	if err := s.Invites.Create(ctx, inv); err != nil {
		return CreatedInvite{}, fmt.Errorf("create invite: %w", err)
	}
	return CreatedInvite{Invite: inv, Code: code}, nil
}

// ListInvites returns every invite, newest first. Errors: domain.ErrForbidden.
func (s *AdminService) ListInvites(ctx context.Context, sess domain.Session) ([]InviteInfo, error) {
	if err := requireAdmin(sess); err != nil {
		return nil, err
	}
	out, err := s.Invites.List(ctx)
	if err != nil {
		return nil, fmt.Errorf("list invites: %w", err)
	}
	return out, nil
}

// RevokeInvite revokes an invite so it can no longer be used.
// Errors: domain.ErrForbidden, domain.ErrNotFound.
func (s *AdminService) RevokeInvite(ctx context.Context, sess domain.Session, id string) error {
	if err := requireAdmin(sess); err != nil {
		return err
	}
	if !domain.ValidID(id) {
		return domain.ErrNotFound
	}
	if err := s.Invites.Revoke(ctx, id, clockNow(s.Clock)); err != nil {
		return fmt.Errorf("revoke invite: %w", err)
	}
	return nil
}

// ListUsers returns every user with its usage. Errors: domain.ErrForbidden.
func (s *AdminService) ListUsers(ctx context.Context, sess domain.Session) ([]UserSummary, error) {
	if err := requireAdmin(sess); err != nil {
		return nil, err
	}
	users, err := s.Users.List(ctx)
	if err != nil {
		return nil, fmt.Errorf("list users: %w", err)
	}
	out := make([]UserSummary, 0, len(users))
	for _, u := range users {
		sum, err := s.summary(ctx, u)
		if err != nil {
			return nil, err
		}
		out = append(out, sum)
	}
	return out, nil
}

// SetUserQuota sets the user's document limit; nil resets it to the default.
// Errors: domain.ErrForbidden, domain.ErrInvalidInput (negative), domain.ErrNotFound.
func (s *AdminService) SetUserQuota(ctx context.Context, sess domain.Session, id string, maxDocuments *int) (UserSummary, error) {
	if err := requireAdmin(sess); err != nil {
		return UserSummary{}, err
	}
	if maxDocuments != nil && *maxDocuments < 0 {
		return UserSummary{}, fmt.Errorf("%w: max_documents must be >= 0 or null", domain.ErrInvalidInput)
	}
	if !domain.ValidID(id) {
		return UserSummary{}, domain.ErrNotFound
	}
	if err := s.Users.SetMaxDocuments(ctx, id, maxDocuments); err != nil {
		return UserSummary{}, fmt.Errorf("set max documents: %w", err)
	}
	u, err := s.Users.GetByID(ctx, id)
	if err != nil {
		return UserSummary{}, fmt.Errorf("get user: %w", err)
	}
	return s.summary(ctx, u)
}

func (s *AdminService) summary(ctx context.Context, u domain.User) (UserSummary, error) {
	us, err := s.Docs.Usage(ctx, u.ID)
	if err != nil {
		return UserSummary{}, fmt.Errorf("read usage: %w", err)
	}
	u.Role = u.Role.OrUser()
	return UserSummary{User: u, Documents: us.Documents, StoredBytes: us.StoredBytes}, nil
}
