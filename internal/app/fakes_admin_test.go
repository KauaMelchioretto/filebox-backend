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
