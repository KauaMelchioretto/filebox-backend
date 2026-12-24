package app

import (
	"bytes"
	"context"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/KauaMelchioretto/filebox-backend/internal/domain"
)

// fakeInvites is an in-memory InviteRepository; fakeUsers.CreateWithInvite consumes from it.
type fakeInvites struct {
	mu sync.Mutex
	m  map[string]*domain.Invite
}

func newFakeInvites() *fakeInvites { return &fakeInvites{m: map[string]*domain.Invite{}} }

func (f *fakeInvites) Create(_ context.Context, inv domain.Invite) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.m[inv.ID] = &inv
	return nil
}

func (f *fakeInvites) List(context.Context) ([]InviteInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []InviteInfo
	for _, inv := range f.m {
		out = append(out, InviteInfo{Invite: *inv})
	}
	slices.SortFunc(out, func(a, b InviteInfo) int { return b.Invite.CreatedAt.Compare(a.Invite.CreatedAt) })
	return out, nil
}

func (f *fakeInvites) Revoke(_ context.Context, id string, at time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	inv, ok := f.m[id]
	if !ok {
		return domain.ErrNotFound
	}
	if inv.RevokedAt.IsZero() {
		inv.RevokedAt = at
	}
	return nil
}

func (f *fakeUsers) CreateWithInvite(ctx context.Context, u domain.User, codeHash []byte, now time.Time) error {
	inv := f.invites
	if inv == nil {
		return domain.ErrInvalidInvite
	}
	inv.mu.Lock()
	defer inv.mu.Unlock()
	var found *domain.Invite
	for _, i := range inv.m {
		if bytes.Equal(i.CodeHash, codeHash) && i.UsedAt.IsZero() && i.RevokedAt.IsZero() && now.Before(i.ExpiresAt) {
			found = i
		}
	}
	if found == nil {
		return domain.ErrInvalidInvite
	}
	if err := f.Create(ctx, u); err != nil {
		return err
	}
	found.UsedAt, found.UsedBy = now, u.ID
	return nil
}

func (f *fakeUsers) List(context.Context) ([]domain.User, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []domain.User
	for _, u := range f.byNick {
		out = append(out, u)
	}
	slices.SortFunc(out, func(a, b domain.User) int { return strings.Compare(a.Nickname, b.Nickname) })
	return out, nil
}

func (f *fakeUsers) SetMaxDocuments(_ context.Context, id string, maxDocuments *int) error {
	return f.update(id, func(u *domain.User) { u.MaxDocuments = maxDocuments })
}

func (f *fakeUsers) SetRole(_ context.Context, id string, role domain.Role) error {
	return f.update(id, func(u *domain.User) { u.Role = role })
}

func (f *fakeUsers) update(id string, fn func(*domain.User)) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for k, u := range f.byNick {
		if u.ID == id {
			fn(&u)
			f.byNick[k] = u
			return nil
		}
	}
	return domain.ErrNotFound
}

func intPtr(n int) *int { return &n }

// fakeAccounts is an in-memory AccountRepository over fakeUsers. It keeps a real queue and
// leaves the last administrator to the SQL tests.
type fakeAccounts struct {
	users *fakeUsers
	mu    sync.Mutex
	queue []PendingBlob
	audit []domain.AuditEntry
	err   error // returned by every queue operation
	// onChange runs when the state of an account changes, before the caller goes on.
	onChange func(id string)
}

func (f *fakeAccounts) change(id string, st domain.UserStatus, e domain.AuditEntry) error {
	if err := f.users.update(id, func(u *domain.User) { u.Status = st }); err != nil {
		return err
	}
	f.mu.Lock()
	f.audit = append(f.audit, e)
	f.mu.Unlock()
	if f.onChange != nil {
		f.onChange(id)
	}
	return nil
}

func (f *fakeAccounts) SetStatus(_ context.Context, id string, st domain.UserStatus, e domain.AuditEntry) error {
	return f.change(id, st, e)
}

func (f *fakeAccounts) BeginDeletion(_ context.Context, id string, e domain.AuditEntry) error {
	return f.change(id, domain.UserDeleting, e)
}

func (f *fakeAccounts) PendingBlobs(_ context.Context, limit int) ([]PendingBlob, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.queue[:min(limit, len(f.queue))]), f.err
}

func (f *fakeAccounts) PendingBlobsOf(_ context.Context, ownerID string) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, b := range f.queue {
		if b.OwnerID == ownerID {
			n++
		}
	}
	return n, nil
}

func (f *fakeAccounts) take(blobID string) (PendingBlob, bool) {
	i := slices.IndexFunc(f.queue, func(b PendingBlob) bool { return b.BlobID == blobID })
	if i < 0 {
		return PendingBlob{}, false
	}
	b := f.queue[i]
	f.queue = slices.Delete(f.queue, i, i+1)
	return b, true
}

func (f *fakeAccounts) BlobDeleted(_ context.Context, blobID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return f.err
	}
	f.take(blobID)
	return nil
}

func (f *fakeAccounts) PostponeBlob(_ context.Context, blobID string, _ time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if b, ok := f.take(blobID); ok {
		f.queue = append(f.queue, b)
	}
	return f.err
}

func (f *fakeAccounts) FinishDeletions(ctx context.Context, _ time.Time) ([]string, error) {
	users, _ := f.users.List(ctx)
	var done []string
	for _, u := range users {
		if n, _ := f.PendingBlobsOf(ctx, u.ID); u.Status == domain.UserDeleting && n == 0 {
			f.users.mu.Lock()
			delete(f.users.byNick, strings.ToLower(u.Nickname))
			f.users.mu.Unlock()
			done = append(done, u.ID)
		}
	}
	return done, nil
}

func (f *fakeAccounts) DeleteDocument(context.Context, string, string, domain.AuditEntry) error {
	return domain.ErrNotFound
}

func (f *fakeAccounts) RecordAudit(_ context.Context, e domain.AuditEntry) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.audit = append(f.audit, e)
	return nil
}

func (f *fakeAccounts) pending() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.queue)
}

// stubAuthorizer answers with fixed decisions.
type stubAuthorizer struct{ admin, recent error }

func (s stubAuthorizer) AuthorizeAdmin(context.Context, domain.Session) error { return s.admin }
func (s stubAuthorizer) RequireRecentAuth(domain.Session) error               { return s.recent }
