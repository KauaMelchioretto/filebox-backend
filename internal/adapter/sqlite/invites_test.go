package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/KauaMelchioretto/filebox-backend/internal/domain"
)

func TestMigrationFromV1KeepsUsers(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "f.db")
	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	v1, err := migrationsFS.ReadFile("migrations/0001_init.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{string(v1), "PRAGMA user_version = 1",
		`INSERT INTO users (id, nickname, password_hash, wrapped_key, created_at) VALUES ('u1', 'old', 'h', x'01', 1)`} {
		if _, err := raw.ExecContext(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	_ = raw.Close()

	db, err := Open(ctx, path)
	if err != nil {
		t.Fatalf("migrate: %v", err)
	}
	defer db.Close()
	u, err := NewUserRepo(db).GetByID(ctx, "u1")
	if err != nil || u.Nickname != "old" || u.Role != domain.RoleUser || u.MaxDocuments != nil {
		t.Fatalf("user after migration = %+v, %v", u, err)
	}
}

func TestUserRepoRoleAndQuota(t *testing.T) {
	ctx := context.Background()
	repo := NewUserRepo(openTemp(t))
	u := mkUser("alice")
	if err := repo.Create(ctx, u); err != nil {
		t.Fatal(err)
	}
	five := 5
	steps := []struct {
		name string
		max  *int
		role domain.Role
	}{
		{name: "custom", max: &five, role: domain.RoleUser},
		{name: "reset", max: nil, role: domain.RoleAdmin},
	}
	for _, st := range steps {
		if err := repo.SetMaxDocuments(ctx, u.ID, st.max); err != nil {
			t.Fatalf("%s: %v", st.name, err)
		}
		if err := repo.SetRole(ctx, u.ID, st.role); err != nil {
			t.Fatalf("%s: %v", st.name, err)
		}
		got, _ := repo.GetByID(ctx, u.ID)
		if got.Role != st.role || (got.MaxDocuments == nil) != (st.max == nil) || (st.max != nil && *got.MaxDocuments != *st.max) {
			t.Fatalf("%s: user = %+v", st.name, got)
		}
	}
	if err := repo.SetMaxDocuments(ctx, domain.NewID(), nil); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("unknown id: %v", err)
	}
	if err := repo.SetRole(ctx, u.ID, "root"); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("bad role: %v", err)
	}
	list, err := repo.List(ctx)
	if err != nil || len(list) != 1 || list[0].ID != u.ID {
		t.Fatalf("List = %+v, %v", list, err)
	}
}

func TestCreateWithInvite(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	tests := []struct {
		name   string
		setup  func(t *testing.T, users *UserRepo, inv *InviteRepo, i domain.Invite)
		modify func(i *domain.Invite)
		want   error
	}{
		{name: "valid"},
		{name: "used", setup: func(t *testing.T, users *UserRepo, _ *InviteRepo, i domain.Invite) {
			if err := users.CreateWithInvite(ctx, mkUser("first"), i.CodeHash, now); err != nil {
				t.Fatal(err)
			}
		}, want: domain.ErrInvalidInvite},
		{name: "revoked", setup: func(t *testing.T, _ *UserRepo, inv *InviteRepo, i domain.Invite) {
			if err := inv.Revoke(ctx, i.ID, now); err != nil {
				t.Fatal(err)
			}
		}, want: domain.ErrInvalidInvite},
		{name: "expired", modify: func(i *domain.Invite) { i.ExpiresAt = now }, want: domain.ErrInvalidInvite},
		{name: "unknown code", modify: func(i *domain.Invite) { i.CodeHash = domain.HashInviteCode("OTHER") }, want: domain.ErrInvalidInvite},
		{name: "duplicate nickname", setup: func(t *testing.T, users *UserRepo, _ *InviteRepo, _ domain.Invite) {
			if err := users.Create(ctx, mkUser("ALICE")); err != nil {
				t.Fatal(err)
			}
		}, want: domain.ErrNicknameTaken},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			db := openTemp(t)
			users, inv := NewUserRepo(db), NewInviteRepo(db)
			_, hash := domain.NewInviteCode()
			i := domain.Invite{ID: domain.NewID(), CodeHash: hash, CreatedAt: now.Add(-time.Hour), ExpiresAt: now.Add(time.Hour)}
			stored := i
			if tc.modify != nil {
				tc.modify(&stored)
				stored.CodeHash = hash
			}
			if err := inv.Create(ctx, stored); err != nil {
				t.Fatal(err)
			}
			if tc.setup != nil {
				tc.setup(t, users, inv, i)
			}
			code := hash
			if tc.modify != nil {
				probe := i
				tc.modify(&probe)
				code = probe.CodeHash
			}
			u := mkUser("alice")
			err := users.CreateWithInvite(ctx, u, code, now)
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
			list, lerr := inv.List(ctx)
			if lerr != nil || len(list) != 1 {
				t.Fatalf("List = %+v, %v", list, lerr)
			}
			got := list[0]
			switch tc.name {
			case "valid":
				if got.Invite.UsedBy != u.ID || got.UsedByNickname != "alice" || !got.Invite.UsedAt.Equal(now) {
					t.Fatalf("invite = %+v", got)
				}
			case "duplicate nickname":
				if !got.Invite.UsedAt.IsZero() || got.Invite.UsedBy != "" {
					t.Fatalf("invite consumed by a failed registration: %+v", got)
				}
			}
		})
	}
}

func TestInviteRevokeUnknown(t *testing.T) {
	if err := NewInviteRepo(openTemp(t)).Revoke(context.Background(), domain.NewID(), time.Now()); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("err = %v", err)
	}
}
