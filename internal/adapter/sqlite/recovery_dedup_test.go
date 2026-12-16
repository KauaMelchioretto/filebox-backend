package sqlite

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/KauaMelchioretto/filebox-backend/internal/domain"
)

func openTestDB(t *testing.T) *DB {
	t.Helper()
	db, err := Open(context.Background(), filepath.Join(t.TempDir(), "f.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func TestMigrationFromV02(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "old.db")
	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	v1, err := migrationsFS.ReadFile("migrations/0001_init.sql")
	if err != nil {
		t.Fatal(err)
	}
	v2, err := migrationsFS.ReadFile("migrations/0002_roles_invites.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{string(v1), string(v2), "PRAGMA user_version = 2",
		`INSERT INTO users (id, nickname, password_hash, wrapped_key, created_at) VALUES ('u1', 'old', 'h', x'01', 1)`,
		`INSERT INTO documents (id, owner_id, sealed_meta, size, compressed_size, stored_size, created_at)
		 VALUES ('d1', 'u1', x'02', 10, 5, 7, 2), ('d2', 'u1', x'03', 20, 9, 11, 3)`} {
		if _, err := raw.ExecContext(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	if err := raw.Close(); err != nil {
		t.Fatal(err)
	}

	db, err := Open(ctx, path)
	if err != nil {
		t.Fatalf("migrate: %v", err)
	}
	defer db.Close()
	u, err := NewUserRepo(db).GetByID(ctx, "u1")
	if err != nil {
		t.Fatal(err)
	}
	if u.RecoveryWrappedKey != nil {
		t.Fatalf("old user has a recovery key: %x", u.RecoveryWrappedKey)
	}
	docs := NewDocumentRepo(db)
	d, err := docs.Get(ctx, "u1", "d1")
	if err != nil {
		t.Fatal(err)
	}
	if d.BlobID != "d1" || d.DedupKey != nil {
		t.Fatalf("migrated document: blob_id %q, dedup_key %x", d.BlobID, d.DedupKey)
	}
	us, err := docs.Usage(ctx, "u1")
	if err != nil {
		t.Fatal(err)
	}
	if us.Documents != 2 || us.OriginalBytes != 30 || us.StoredBytes != 18 {
		t.Fatalf("usage = %+v", us)
	}
	if orphan, err := docs.Delete(ctx, "u1", "d1"); err != nil || orphan != "d1" {
		t.Fatalf("delete old document: orphan %q, err %v", orphan, err)
	}
}

func TestDocumentDedupReferences(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	users, docs := NewUserRepo(db), NewDocumentRepo(db)
	a, b := mkUser("alice"), mkUser("bob")
	for _, u := range []domain.User{a, b} {
		if err := users.Create(ctx, u); err != nil {
			t.Fatal(err)
		}
	}
	at := time.Now().UTC()
	key := bytes.Repeat([]byte{9}, 32)
	first := mkDoc(a.ID, at, 100, 40)
	first.BlobID, first.DedupKey = first.ID, key
	if err := docs.Create(ctx, first); err != nil {
		t.Fatal(err)
	}
	second := mkDoc(a.ID, at.Add(time.Second), 100, 40)
	second.BlobID, second.DedupKey = first.ID, key
	if err := docs.Create(ctx, second); err != nil {
		t.Fatalf("create deduplicated: %v", err)
	}

	got, err := docs.FindByDedupKey(ctx, a.ID, key)
	if err != nil || got.ID != first.ID || got.BlobID != first.ID {
		t.Fatalf("find = %+v, %v", got, err)
	}
	if _, err := docs.FindByDedupKey(ctx, b.ID, key); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("other owner: err = %v", err)
	}
	us, err := docs.Usage(ctx, a.ID)
	if err != nil || us.Documents != 2 || us.OriginalBytes != 200 || us.StoredBytes != 40 {
		t.Fatalf("usage = %+v, %v (stored bytes must count the shared blob once)", us, err)
	}

	// Another owner cannot point at alice's blob.
	theft := mkDoc(b.ID, at, 100, 40)
	theft.BlobID = first.ID
	if err := docs.Create(ctx, theft); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("cross-owner blob reference: err = %v", err)
	}

	if orphan, err := docs.Delete(ctx, a.ID, first.ID); err != nil || orphan != "" {
		t.Fatalf("delete first: orphan %q, err %v (blob still shared)", orphan, err)
	}
	if orphan, err := docs.Delete(ctx, a.ID, second.ID); err != nil || orphan != first.ID {
		t.Fatalf("delete second: orphan %q, err %v", orphan, err)
	}
	late := mkDoc(a.ID, at, 100, 40)
	late.BlobID = first.ID
	if err := docs.Create(ctx, late); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("reference to a deleted blob: err = %v", err)
	}
}

func TestUpdateCredentials(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	users := NewUserRepo(db)
	u := mkUser("alice")
	u.RecoveryWrappedKey = []byte{4, 5}
	if err := users.Create(ctx, u); err != nil {
		t.Fatal(err)
	}
	to := domain.Credentials{PasswordHash: "new", WrappedKey: []byte{6}, RecoveryWrappedKey: []byte{7}}
	if err := users.UpdateCredentials(ctx, u.ID, u.Credentials(), to); err != nil {
		t.Fatal(err)
	}
	got, err := users.GetByID(ctx, u.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.PasswordHash != "new" || !bytes.Equal(got.WrappedKey, []byte{6}) || !bytes.Equal(got.RecoveryWrappedKey, []byte{7}) {
		t.Fatalf("user = %+v", got)
	}
	// Stale from (already replaced): compare-and-swap fails.
	if err := users.UpdateCredentials(ctx, u.ID, u.Credentials(), to); !errors.Is(err, domain.ErrInvalidCredentials) {
		t.Fatalf("stale update: err = %v", err)
	}
	// Clearing and matching a NULL recovery key.
	cleared := domain.Credentials{PasswordHash: "n2", WrappedKey: []byte{8}}
	if err := users.UpdateCredentials(ctx, u.ID, got.Credentials(), cleared); err != nil {
		t.Fatal(err)
	}
	if err := users.UpdateCredentials(ctx, u.ID, cleared, to); err != nil {
		t.Fatalf("update from NULL recovery key: %v", err)
	}
	if err := users.UpdateCredentials(ctx, "missing", to, cleared); !errors.Is(err, domain.ErrInvalidCredentials) {
		t.Fatalf("missing user: err = %v", err)
	}
}
