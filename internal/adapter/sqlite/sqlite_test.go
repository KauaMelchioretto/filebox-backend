package sqlite

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/KauaMelchioretto/filebox-backend/internal/domain"
)

func openTemp(t *testing.T) *DB {
	t.Helper()
	db, err := Open(context.Background(), filepath.Join(t.TempDir(), "f.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func mkUser(nick string) domain.User {
	return domain.User{
		ID: domain.NewID(), Nickname: nick, PasswordHash: "hash",
		WrappedKey: []byte{1, 2, 3}, CreatedAt: time.Now().UTC().Truncate(time.Nanosecond),
	}
}

func mkDoc(owner string, at time.Time, size, stored int64) domain.Document {
	return domain.Document{
		ID: domain.NewID(), OwnerID: owner, SealedMeta: []byte("meta"),
		Size: size, CompressedSize: size / 2, StoredSize: stored, CreatedAt: at,
	}
}

func TestMigrationsIdempotentOnReopen(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "f.db")
	db, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	u := mkUser("alice")
	if err := NewUserRepo(db).Create(ctx, u); err != nil {
		t.Fatal(err)
	}
	var v int
	migs, err := loadMigrations(migrationsFS)
	if err != nil {
		t.Fatal(err)
	}
	want := migs[len(migs)-1].version
	if err := db.sql.QueryRow("PRAGMA user_version").Scan(&v); err != nil || v != want {
		t.Fatalf("user_version = %d, err %v; want %d", v, err, want)
	}
	var fk int
	if err := db.sql.QueryRow("PRAGMA foreign_keys").Scan(&fk); err != nil || fk != 1 {
		t.Fatalf("foreign_keys = %d, err %v", fk, err)
	}
	var mode string
	if err := db.sql.QueryRow("PRAGMA journal_mode").Scan(&mode); err != nil || mode != "wal" {
		t.Fatalf("journal_mode = %q, err %v", mode, err)
	}
	var bt int
	if err := db.sql.QueryRow("PRAGMA busy_timeout").Scan(&bt); err != nil || bt != 5000 {
		t.Fatalf("busy_timeout = %d, err %v", bt, err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	db2, err := Open(ctx, path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer db2.Close()
	got, err := NewUserRepo(db2).GetByID(ctx, u.ID)
	if err != nil || got.Nickname != "alice" {
		t.Fatalf("data lost after reopen: %+v %v", got, err)
	}
}

func TestOpenErrors(t *testing.T) {
	if _, err := Open(context.Background(), filepath.Join(t.TempDir(), "no", "such", "dir", "f.db")); err == nil {
		t.Fatal("expected error for unreachable path")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Open(ctx, filepath.Join(t.TempDir(), "f.db")); err == nil {
		t.Fatal("expected error for cancelled context")
	}
}

func TestUserRepo(t *testing.T) {
	ctx := context.Background()
	repo := NewUserRepo(openTemp(t))
	u := mkUser("Alice")
	if err := repo.Create(ctx, u); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name string
		run  func() error
		want error
	}{
		{"duplicate same case", func() error { return repo.Create(ctx, mkUser("Alice")) }, domain.ErrNicknameTaken},
		{"duplicate other case", func() error { return repo.Create(ctx, mkUser("aLICE")) }, domain.ErrNicknameTaken},
		{"duplicate id different nick", func() error {
			d := mkUser("bob")
			d.ID = u.ID
			if err := repo.Create(ctx, d); err == nil || errors.Is(err, domain.ErrNicknameTaken) {
				return errors.New("want non-nickname error")
			}
			return nil
		}, nil},
		{"get by nickname ci", func() error {
			got, err := repo.GetByNickname(ctx, "ALICE")
			if err == nil && (got.ID != u.ID || got.Nickname != "Alice") {
				return errors.New("wrong user")
			}
			return err
		}, nil},
		{"get by id roundtrip", func() error {
			got, err := repo.GetByID(ctx, u.ID)
			if err != nil {
				return err
			}
			if got.PasswordHash != u.PasswordHash || string(got.WrappedKey) != string(u.WrappedKey) ||
				!got.CreatedAt.Equal(u.CreatedAt) || got.CreatedAt.Location() != time.UTC {
				return errors.New("mismatch: " + got.CreatedAt.String())
			}
			return nil
		}, nil},
		{"nickname not found", func() error { _, err := repo.GetByNickname(ctx, "nobody"); return err }, domain.ErrNotFound},
		{"id not found", func() error { _, err := repo.GetByID(ctx, "x"); return err }, domain.ErrNotFound},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.run()
			if tt.want == nil && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if tt.want != nil && !errors.Is(err, tt.want) {
				t.Fatalf("err = %v, want %v", err, tt.want)
			}
		})
	}
}

func TestDocumentRepo(t *testing.T) {
	ctx := context.Background()
	db := openTemp(t)
	users, docs := NewUserRepo(db), NewDocumentRepo(db)
	a, b := mkUser("alice"), mkUser("bobby")
	for _, u := range []domain.User{a, b} {
		if err := users.Create(ctx, u); err != nil {
			t.Fatal(err)
		}
	}
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	d1 := mkDoc(a.ID, base, 100, 120)
	d2 := mkDoc(a.ID, base.Add(time.Hour), 200, 230)
	d3 := mkDoc(a.ID, base.Add(time.Hour), 300, 340) // same time as d2: tie broken by id
	db1 := mkDoc(b.ID, base, 7, 9)
	for _, d := range []domain.Document{d1, d2, d3, db1} {
		if err := docs.Create(ctx, d); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("get roundtrip", func(t *testing.T) {
		got, err := docs.Get(ctx, a.ID, d1.ID)
		if err != nil {
			t.Fatal(err)
		}
		if got.ID != d1.ID || got.OwnerID != a.ID || string(got.SealedMeta) != "meta" || got.Size != 100 ||
			got.CompressedSize != 50 || got.StoredSize != 120 || !got.CreatedAt.Equal(base) ||
			got.CreatedAt.Location() != time.UTC {
			t.Fatalf("mismatch: %+v", got)
		}
	})

	t.Run("list order", func(t *testing.T) {
		got, err := docs.List(ctx, a.ID)
		if err != nil {
			t.Fatal(err)
		}
		first, second := d2.ID, d3.ID
		if second < first {
			first, second = second, first
		}
		want := []string{first, second, d1.ID}
		if len(got) != 3 {
			t.Fatalf("len = %d", len(got))
		}
		for i, id := range want {
			if got[i].ID != id {
				t.Fatalf("pos %d = %s, want %s", i, got[i].ID, id)
			}
		}
	})

	t.Run("owner isolation", func(t *testing.T) {
		if _, err := docs.Get(ctx, b.ID, d1.ID); !errors.Is(err, domain.ErrNotFound) {
			t.Fatalf("Get other owner: %v", err)
		}
		if _, err := docs.Delete(ctx, b.ID, d1.ID); !errors.Is(err, domain.ErrNotFound) {
			t.Fatalf("Delete other owner: %v", err)
		}
		if _, err := docs.Get(ctx, a.ID, d1.ID); err != nil {
			t.Fatalf("doc must survive: %v", err)
		}
		got, err := docs.List(ctx, "nobody")
		if err != nil || len(got) != 0 {
			t.Fatalf("List stranger = %v, %v", got, err)
		}
	})

	t.Run("usage", func(t *testing.T) {
		u, err := docs.Usage(ctx, a.ID)
		if err != nil {
			t.Fatal(err)
		}
		if u.Documents != 3 || u.OriginalBytes != 600 || u.StoredBytes != 690 || u.QuotaBytes != 0 {
			t.Fatalf("usage = %+v", u)
		}
		empty, err := docs.Usage(ctx, "nobody")
		if err != nil || empty != (domain.Usage{}) {
			t.Fatalf("empty usage = %+v, %v", empty, err)
		}
	})

	t.Run("foreign key rejects unknown owner", func(t *testing.T) {
		if err := docs.Create(ctx, mkDoc("ghost", base, 1, 1)); err == nil {
			t.Fatal("expected FK violation")
		}
	})

	t.Run("cascade on user delete", func(t *testing.T) {
		if _, err := db.sql.ExecContext(ctx, `DELETE FROM users WHERE id = ?`, b.ID); err != nil {
			t.Fatal(err)
		}
		if _, err := docs.Get(ctx, b.ID, db1.ID); !errors.Is(err, domain.ErrNotFound) {
			t.Fatalf("cascade failed: %v", err)
		}
	})

	t.Run("delete", func(t *testing.T) {
		if orphan, err := docs.Delete(ctx, a.ID, d1.ID); err != nil || orphan != d1.ID {
			t.Fatalf("orphan = %q, err = %v", orphan, err)
		}
		if _, err := docs.Delete(ctx, a.ID, d1.ID); !errors.Is(err, domain.ErrNotFound) {
			t.Fatalf("second delete: %v", err)
		}
		if _, err := docs.Get(ctx, a.ID, d1.ID); !errors.Is(err, domain.ErrNotFound) {
			t.Fatalf("get after delete: %v", err)
		}
	})

	t.Run("duplicate id", func(t *testing.T) {
		if err := docs.Create(ctx, d2); err == nil {
			t.Fatal("expected duplicate error")
		}
	})

	t.Run("ping", func(t *testing.T) {
		if err := docs.Ping(ctx); err != nil {
			t.Fatal(err)
		}
	})
}

func TestClosedDBErrors(t *testing.T) {
	ctx := context.Background()
	db := openTemp(t)
	users, docs := NewUserRepo(db), NewDocumentRepo(db)
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if err := users.Create(ctx, mkUser("alice")); err == nil || errors.Is(err, domain.ErrNicknameTaken) {
		t.Fatalf("Create: %v", err)
	}
	if _, err := users.GetByID(ctx, "x"); err == nil || errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("GetByID: %v", err)
	}
	if _, err := docs.Get(ctx, "a", "b"); err == nil || errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("Get: %v", err)
	}
	if _, err := docs.List(ctx, "a"); err == nil {
		t.Fatal("List: want error")
	}
	if _, err := docs.Delete(ctx, "a", "b"); err == nil || errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := docs.Usage(ctx, "a"); err == nil {
		t.Fatal("Usage: want error")
	}
	if err := docs.Ping(ctx); err == nil {
		t.Fatal("Ping: want error")
	}
}
