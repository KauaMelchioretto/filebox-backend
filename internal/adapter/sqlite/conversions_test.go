package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/KauaMelchioretto/filebox-backend/internal/adapter/blobstore"
	"github.com/KauaMelchioretto/filebox-backend/internal/app"
	"github.com/KauaMelchioretto/filebox-backend/internal/domain"
)

func TestMigrationFromV03AndInterruptedConversion(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	path := filepath.Join(dir, "filebox.db")
	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	old := &DB{sql: raw}
	migrations, err := loadMigrations(migrationsFS)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range migrations[:3] {
		if err := old.apply(ctx, m); err != nil {
			t.Fatal(err)
		}
	}
	u := mkUser("alice")
	if err := insertOldUser(ctx, old, u); err != nil {
		t.Fatal(err)
	}
	doc := mkDoc(u.ID, time.Now(), 10, 6)
	if err := NewDocumentRepo(old).Create(ctx, doc); err != nil {
		t.Fatal(err)
	}
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}

	db, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	jobs := NewConversionRepo(db)
	job := domain.Conversion{ID: domain.NewID(), OwnerID: u.ID, SourceID: doc.ID, Target: "md", CreatedAt: time.Now()}
	if err := jobs.Enqueue(ctx, job); err != nil {
		t.Fatal(err)
	}
	if ok, err := jobs.Start(ctx, job, time.Now()); err != nil || !ok {
		t.Fatal(ok, err)
	}
	blobs, err := blobstore.New(filepath.Join(dir, "store"))
	if err != nil {
		t.Fatal(err)
	}
	w, err := blobs.Create(ctx, job.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	db, err = Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	jobs = NewConversionRepo(db)
	service := app.NewConversionService(&app.DocumentService{Blobs: blobs}, jobs, nil, nil)
	for range 2 {
		if err := service.Recover(ctx); err != nil {
			t.Fatal(err)
		}
	}
	got, err := jobs.Get(ctx, u.ID, job.ID)
	if err != nil || got.Status != domain.Failed || got.ErrorCode != "authorization_expired" {
		t.Fatal(got, err)
	}
	if _, err := blobs.Open(ctx, job.ID); !errors.Is(err, domain.ErrNotFound) {
		t.Fatal(err)
	}
	if docs, err := NewDocumentRepo(db).List(ctx, u.ID); err != nil || len(docs) != 1 || docs[0].ID != doc.ID {
		t.Fatal(docs, err)
	}
}

func TestConversionCommitAndRedelivery(t *testing.T) {
	db := openTemp(t)
	ctx := context.Background()
	u := mkUser("alice")
	if err := NewUserRepo(db).Create(ctx, u); err != nil {
		t.Fatal(err)
	}
	docs := NewDocumentRepo(db)
	source := mkDoc(u.ID, time.Now(), 10, 6)
	if err := docs.Create(ctx, source); err != nil {
		t.Fatal(err)
	}
	jobs := NewConversionRepo(db)
	j := domain.Conversion{ID: domain.NewID(), OwnerID: u.ID, SourceID: source.ID, Target: "md", CreatedAt: time.Now()}
	if err := jobs.Enqueue(ctx, j); err != nil {
		t.Fatal(err)
	}
	if pending, err := jobs.Pending(ctx); err != nil || len(pending) != 1 || pending[0].ID != j.ID {
		t.Fatal(pending, err)
	}
	if ok, err := jobs.Start(ctx, j, time.Now()); err != nil || !ok {
		t.Fatal(ok, err)
	}
	output := mkDoc(u.ID, time.Now(), 10, 6)
	output.ID = j.ID
	for _, limits := range []struct {
		count int
		bytes int64
	}{{1, 0}, {2, 10}} {
		if err := jobs.Complete(ctx, output, limits.count, limits.bytes, time.Now(), nil); !errors.Is(err, domain.ErrQuotaExceeded) {
			t.Fatal(err)
		}
		got, err := jobs.Get(ctx, u.ID, j.ID)
		if err != nil || got.Status != domain.Running {
			t.Fatal(got, err)
		}
		if _, err := docs.Get(ctx, u.ID, j.ID); !errors.Is(err, domain.ErrNotFound) {
			t.Fatal(err)
		}
	}
	output.BlobID = source.ID
	if err := jobs.Complete(ctx, output, 2, 10, time.Now(), nil); err != nil {
		t.Fatal(err)
	}
	if ok, err := jobs.Start(ctx, j, time.Now()); ok || err != nil {
		t.Fatal(ok, err)
	}
	if err := jobs.Complete(ctx, output, 2, 10, time.Now(), nil); !errors.Is(err, domain.ErrNotFound) {
		t.Fatal(err)
	}
	if err := jobs.Fail(ctx, j, "unexpected", time.Now()); err != nil {
		t.Fatal(err)
	}
	got, err := jobs.Get(ctx, u.ID, j.ID)
	if err != nil || got.Status != domain.Succeeded || got.ErrorCode != "" {
		t.Fatal(got, err)
	}
	if err := jobs.Prune(ctx, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := jobs.Get(ctx, u.ID, j.ID); !errors.Is(err, domain.ErrNotFound) {
		t.Fatal(err)
	}
	if usage, err := docs.Usage(ctx, u.ID); err != nil || usage.Documents != 2 || usage.StoredBytes != 6 {
		t.Fatal(usage, err)
	}
}

func TestConversionSheetsMigrationAndPublication(t *testing.T) {
	ctx := t.Context()
	file := filepath.Join(t.TempDir(), "old.db")
	raw, err := sql.Open("sqlite", file)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	raw.SetMaxOpenConns(1)
	old := &DB{sql: raw}
	migrations, err := loadMigrations(migrationsFS)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range migrations {
		if m.version > 4 {
			break
		}
		if err := old.apply(ctx, m); err != nil {
			t.Fatal(err)
		}
	}
	u := mkUser("alice")
	now := time.Now()
	source := mkDoc(u.ID, now, 10, 6)
	if err := insertOldUser(ctx, old, u); err != nil {
		t.Fatal(err)
	}
	if err := NewDocumentRepo(old).Create(ctx, source); err != nil {
		t.Fatal(err)
	}
	legacy := domain.NewID()
	if _, err := raw.ExecContext(ctx, `INSERT INTO conversions (id,owner_id,source_id,target,status,created_at) VALUES (?,?,?,'md','queued',?)`, legacy, u.ID, source.ID, toNanos(now)); err != nil {
		t.Fatal(err)
	}
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}
	db, err := Open(ctx, file)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	jobs := NewConversionRepo(db)
	if got, err := jobs.Get(ctx, u.ID, legacy); err != nil || got.Sheet != nil || len(got.Warnings) != 0 || got.Target != "md" {
		t.Fatal(got, err)
	}
	j := domain.Conversion{ID: domain.NewID(), OwnerID: u.ID, SourceID: source.ID, Target: "csv", Sheet: new(0), CreatedAt: now}
	if err := jobs.Enqueue(ctx, j); err != nil {
		t.Fatal(err)
	}
	if ok, err := jobs.Start(ctx, j, now); err != nil || !ok {
		t.Fatal(ok, err)
	}
	d := mkDoc(u.ID, now, 20, 7)
	d.ID = j.ID
	warnings := []string{"formatting_lost", "formula_cached_values"}
	if err := jobs.Complete(ctx, d, 1, 0, now, warnings); !errors.Is(err, domain.ErrQuotaExceeded) {
		t.Fatal(err)
	}
	if got, err := jobs.Get(ctx, u.ID, j.ID); err != nil || got.Status != domain.Running || got.Sheet == nil || *got.Sheet != 0 || len(got.Warnings) > 0 {
		t.Fatal(got, err)
	}
	if err := jobs.Complete(ctx, d, 2, 0, now, warnings); err != nil {
		t.Fatal(err)
	}
	if ok, err := jobs.Start(ctx, j, now); err != nil || ok {
		t.Fatal(ok, err)
	}
	if got, err := jobs.Get(ctx, u.ID, j.ID); err != nil || got.Status != domain.Succeeded || !slices.Equal(got.Warnings, warnings) {
		t.Fatal(got, err)
	}
	if got, err := NewDocumentRepo(db).List(ctx, u.ID); err != nil || len(got) != 2 {
		t.Fatal(got, err)
	}
}

// insertOldUser stores u as the releases before schema 5 did.
func insertOldUser(ctx context.Context, db *DB, u domain.User) error {
	_, err := db.sql.ExecContext(ctx, `INSERT INTO users (`+baseUserColumns+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		u.ID, u.Nickname, u.PasswordHash, u.WrappedKey, toNanos(u.CreatedAt), string(u.Role.OrUser()),
		nullInt(u.MaxDocuments), nullBytes(u.RecoveryWrappedKey))
	return err
}
