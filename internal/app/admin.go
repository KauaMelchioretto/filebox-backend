package app

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/KauaMelchioretto/filebox-backend/internal/domain"
)

const (
	minInviteTTL = time.Hour
	maxInviteTTL = 720 * time.Hour
)

// AdminService manages invites, accounts and the documents of others. Every method first asks
// Authorizer, so any of them can return domain.ErrUnauthorized, domain.ErrForbidden or
// domain.ErrMFAEnrollmentRequired. It never reads names, types, checksums or content.
type AdminService struct {
	Users   UserRepository
	Invites InviteRepository
	Docs    DocumentRepository
	Clock   Clock

	// Authorizer decides who may administer. Without it only the role of the session counts and
	// what needs a recent authentication is refused.
	Authorizer AdminAuthorizer
	// MFA tells which accounts have a second factor; nil means none.
	MFA MFARepository
	// Account changes need everything below. Locks and Revoker are the ones of AuthService.
	Accounts AccountRepository
	Locks    *AccountLocks
	Revoker  *Revoker
	Tickets  TicketStore
	Cleaner  *Cleaner
	// EnvAdmin is the nickname of the administrator defined by the server configuration, which
	// the next start would impose again; "" when there is none.
	EnvAdmin string
}

// AdminUser is an account as an admin sees it.
type AdminUser struct {
	UserSummary
	MFAEnabled   bool
	ManagedByEnv bool
	PendingFiles int // files still to remove, while the account is being deleted
}

// AdminDocument is a document of someone else: only what is stored in the clear.
type AdminDocument struct {
	ID, OwnerID      string
	Size, StoredSize int64
	CreatedAt        time.Time
	Shared           bool // another document of the owner has the same stored content
}

type correlationKey struct{}

// WithCorrelationID returns ctx with the id that the audit entries of this request carry.
func WithCorrelationID(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, correlationKey{}, id)
}

func (s *AdminService) authorize(ctx context.Context, sess domain.Session) error {
	if s.Authorizer != nil {
		return s.Authorizer.AuthorizeAdmin(ctx, sess)
	}
	if sess.Role != domain.RoleAdmin {
		return domain.ErrForbidden
	}
	return nil
}

// authorizeDestructive is authorize plus a recent authentication (domain.ErrReauthRequired).
func (s *AdminService) authorizeDestructive(ctx context.Context, sess domain.Session) error {
	if err := s.authorize(ctx, sess); err != nil {
		return err
	}
	if s.Authorizer == nil {
		return domain.ErrReauthRequired
	}
	return s.Authorizer.RequireRecentAuth(sess)
}

// CreateInvite creates an invite valid for ttl (1 h to 720 h). The code is returned only here.
// Errors: domain.ErrInvalidInput.
func (s *AdminService) CreateInvite(ctx context.Context, sess domain.Session, ttl time.Duration) (CreatedInvite, error) {
	if err := s.authorize(ctx, sess); err != nil {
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

// ListInvites returns every invite, newest first.
func (s *AdminService) ListInvites(ctx context.Context, sess domain.Session) ([]InviteInfo, error) {
	if err := s.authorize(ctx, sess); err != nil {
		return nil, err
	}
	out, err := s.Invites.List(ctx)
	if err != nil {
		return nil, fmt.Errorf("list invites: %w", err)
	}
	return out, nil
}

// RevokeInvite revokes an invite so it can no longer be used.
// Errors: domain.ErrNotFound.
func (s *AdminService) RevokeInvite(ctx context.Context, sess domain.Session, id string) error {
	if err := s.authorize(ctx, sess); err != nil {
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

// ListUsers returns every account.
func (s *AdminService) ListUsers(ctx context.Context, sess domain.Session) ([]AdminUser, error) {
	if err := s.authorize(ctx, sess); err != nil {
		return nil, err
	}
	users, err := s.Users.List(ctx)
	if err != nil {
		return nil, fmt.Errorf("list users: %w", err)
	}
	out := make([]AdminUser, 0, len(users))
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
// Errors: domain.ErrInvalidInput (negative), domain.ErrNotFound.
func (s *AdminService) SetUserQuota(ctx context.Context, sess domain.Session, id string, maxDocuments *int) (AdminUser, error) {
	if err := s.authorize(ctx, sess); err != nil {
		return AdminUser{}, err
	}
	if maxDocuments != nil && *maxDocuments < 0 {
		return AdminUser{}, fmt.Errorf("%w: max_documents must be >= 0 or null", domain.ErrInvalidInput)
	}
	if !domain.ValidID(id) {
		return AdminUser{}, domain.ErrNotFound
	}
	if err := s.Users.SetMaxDocuments(ctx, id, maxDocuments); err != nil {
		return AdminUser{}, fmt.Errorf("set max documents: %w", err)
	}
	return s.user(ctx, id)
}

// GetUser returns one account. Errors: domain.ErrNotFound, also once a deletion has finished.
func (s *AdminService) GetUser(ctx context.Context, sess domain.Session, id string) (AdminUser, error) {
	if err := s.authorize(ctx, sess); err != nil {
		return AdminUser{}, err
	}
	return s.user(ctx, id)
}

// Deactivate blocks an account, keeping its data, and ends everything it could still act with.
// Repeating it only revokes again. Errors: domain.ErrReauthRequired, domain.ErrNotFound,
// domain.ErrSelfOperation, domain.ErrAdminManagedByEnv, domain.ErrLastAdmin,
// domain.ErrAccountDeleting.
func (s *AdminService) Deactivate(ctx context.Context, sess domain.Session, id string) (AdminUser, error) {
	if err := s.authorizeDestructive(ctx, sess); err != nil {
		return AdminUser{}, err
	}
	u, unlock, err := s.lockUser(ctx, id)
	if err != nil {
		return AdminUser{}, err
	}
	defer unlock()
	if err := removable(sess, u); err != nil {
		return AdminUser{}, err
	}
	// A client that hangs up must not separate the change from the revocation.
	if err := s.Accounts.SetStatus(context.WithoutCancel(ctx), id, domain.UserInactive, s.auditEntry(ctx, sess)); err != nil {
		return AdminUser{}, fmt.Errorf("deactivate account: %w", err)
	}
	s.Revoker.All(id)
	u.User.Status = domain.UserInactive
	return u, nil
}

// Activate unblocks an account, whose user has to log in again. Repeating it has no effect.
// Errors: domain.ErrNotFound, domain.ErrAccountDeleting.
func (s *AdminService) Activate(ctx context.Context, sess domain.Session, id string) (AdminUser, error) {
	if err := s.authorize(ctx, sess); err != nil {
		return AdminUser{}, err
	}
	u, unlock, err := s.lockUser(ctx, id)
	if err != nil {
		return AdminUser{}, err
	}
	defer unlock()
	if u.User.Status == domain.UserInactive {
		// A request already running when the account was blocked may have left an upload or a
		// ticket behind; neither may come back to life.
		s.Revoker.All(id)
	}
	if err := s.Accounts.SetStatus(context.WithoutCancel(ctx), id, domain.UserActive, s.auditEntry(ctx, sess)); err != nil {
		return AdminUser{}, fmt.Errorf("activate account: %w", err)
	}
	u.User.Status = domain.UserActive
	return u, nil
}

// DeleteUser starts the permanent deletion of an account: on return it has no access, no keys
// and no rows, and Cleaner removes its files. confirmNickname is its exact nickname. Repeating
// it while the deletion runs only wakes Cleaner. Errors: domain.ErrReauthRequired,
// domain.ErrNotFound, domain.ErrSelfOperation, domain.ErrAdminManagedByEnv,
// domain.ErrConfirmationMismatch, domain.ErrLastAdmin.
func (s *AdminService) DeleteUser(ctx context.Context, sess domain.Session, id, confirmNickname string) (AdminUser, error) {
	if err := s.authorizeDestructive(ctx, sess); err != nil {
		return AdminUser{}, err
	}
	u, unlock, err := s.lockUser(ctx, id)
	if err != nil {
		return AdminUser{}, err
	}
	defer unlock()
	if err := removable(sess, u); err != nil {
		return AdminUser{}, err
	}
	if confirmNickname != u.User.Nickname {
		return AdminUser{}, domain.ErrConfirmationMismatch
	}
	if err := s.Accounts.BeginDeletion(context.WithoutCancel(ctx), id, s.auditEntry(ctx, sess)); err != nil {
		return AdminUser{}, fmt.Errorf("delete account: %w", err)
	}
	s.Revoker.All(id)
	defer s.Cleaner.Wake()
	// Not read again: a pass of Cleaner may have removed the account already.
	u.User.Status, u.MFAEnabled = domain.UserDeleting, false
	u.Documents, u.StoredBytes = 0, 0
	if u.PendingFiles, err = s.Accounts.PendingBlobsOf(context.WithoutCancel(ctx), id); err != nil {
		return AdminUser{}, fmt.Errorf("count files to delete: %w", err)
	}
	return u, nil
}

// ListDocuments returns the user's documents, newest first. Errors: domain.ErrNotFound.
func (s *AdminService) ListDocuments(ctx context.Context, sess domain.Session, id string) ([]AdminDocument, error) {
	if err := s.authorize(ctx, sess); err != nil {
		return nil, err
	}
	if _, err := s.account(ctx, id); err != nil {
		return nil, err
	}
	docs, err := s.Docs.List(ctx, id)
	if err != nil {
		return nil, fmt.Errorf("list documents: %w", err)
	}
	uses := make(map[string]int, len(docs))
	for _, d := range docs {
		uses[d.StorageID()]++
	}
	out := make([]AdminDocument, 0, len(docs))
	for _, d := range docs {
		out = append(out, AdminDocument{
			ID: d.ID, OwnerID: d.OwnerID, Size: d.Size, StoredSize: d.StoredSize, CreatedAt: d.CreatedAt,
			Shared: uses[d.StorageID()] > 1,
		})
	}
	return out, nil
}

// DeleteDocument deletes one document of the user id with its unused tickets; the stored
// content goes with its last reference. Errors: domain.ErrReauthRequired, domain.ErrNotFound
// (also for a document of someone else).
func (s *AdminService) DeleteDocument(ctx context.Context, sess domain.Session, id, documentID string) error {
	if err := s.authorizeDestructive(ctx, sess); err != nil {
		return err
	}
	if !domain.ValidID(id) || !domain.ValidID(documentID) {
		return domain.ErrNotFound
	}
	if err := s.Accounts.DeleteDocument(context.WithoutCancel(ctx), id, documentID, s.auditEntry(ctx, sess)); err != nil {
		return fmt.Errorf("delete document: %w", err)
	}
	s.Tickets.DeleteDocument(id, documentID)
	s.Cleaner.Wake()
	return nil
}

// AuditRefusal records that action did not happen; code is the problem the caller answers
// with. Ids that are not well formed are left out, since they can be any text.
func (s *AdminService) AuditRefusal(ctx context.Context, sess domain.Session, action, userID, documentID, code string) error {
	e := s.auditEntry(ctx, sess)
	e.Action, e.Result = action, code
	if domain.ValidID(userID) {
		e.TargetUserID = userID
	}
	if domain.ValidID(documentID) {
		e.TargetDocumentID = documentID
	}
	return s.Accounts.RecordAudit(context.WithoutCancel(ctx), e)
}

func (s *AdminService) auditEntry(ctx context.Context, sess domain.Session) domain.AuditEntry {
	id, _ := ctx.Value(correlationKey{}).(string)
	return domain.AuditEntry{At: clockNow(s.Clock), ActorID: sess.UserID, CorrelationID: id}
}

// lockUser locks the account id and reads it. On success the caller must call unlock.
func (s *AdminService) lockUser(ctx context.Context, id string) (_ AdminUser, unlock func(), err error) {
	if !domain.ValidID(id) {
		return AdminUser{}, nil, domain.ErrNotFound
	}
	unlock = s.Locks.Lock(id)
	u, err := s.user(ctx, id)
	if err != nil {
		unlock()
		return AdminUser{}, nil, err
	}
	return u, unlock, nil
}

// removable refuses the accounts that may not be deactivated or deleted. The last
// administrator is refused by the repository, in the statement that changes the state.
func removable(sess domain.Session, u AdminUser) error {
	switch {
	case u.ManagedByEnv:
		return domain.ErrAdminManagedByEnv
	case u.User.ID == sess.UserID:
		return domain.ErrSelfOperation
	}
	return nil
}

func (s *AdminService) account(ctx context.Context, id string) (domain.User, error) {
	if !domain.ValidID(id) {
		return domain.User{}, domain.ErrNotFound
	}
	u, err := s.Users.GetByID(ctx, id)
	if err != nil {
		return domain.User{}, fmt.Errorf("get user: %w", err)
	}
	return u, nil
}

func (s *AdminService) user(ctx context.Context, id string) (AdminUser, error) {
	u, err := s.account(ctx, id)
	if err != nil {
		return AdminUser{}, err
	}
	return s.summary(ctx, u)
}

func (s *AdminService) summary(ctx context.Context, u domain.User) (AdminUser, error) {
	us, err := s.Docs.Usage(ctx, u.ID)
	if err != nil {
		return AdminUser{}, fmt.Errorf("read usage: %w", err)
	}
	u.Role, u.Status = u.Role.OrUser(), u.Status.OrActive()
	out := AdminUser{
		UserSummary:  UserSummary{User: u, Documents: us.Documents, StoredBytes: us.StoredBytes},
		ManagedByEnv: s.EnvAdmin != "" && strings.EqualFold(u.Nickname, s.EnvAdmin),
	}
	if s.MFA != nil {
		_, err := s.MFA.Factor(ctx, u.ID)
		if err != nil && !errors.Is(err, domain.ErrNotFound) {
			return AdminUser{}, fmt.Errorf("read second factor: %w", err)
		}
		out.MFAEnabled = err == nil
	}
	if u.Status == domain.UserDeleting {
		if out.PendingFiles, err = s.Accounts.PendingBlobsOf(ctx, u.ID); err != nil {
			return AdminUser{}, fmt.Errorf("count files to delete: %w", err)
		}
	}
	return out, nil
}
