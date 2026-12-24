package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"github.com/KauaMelchioretto/filebox-backend/internal/domain"
	msqlite "modernc.org/sqlite"
)

// DocumentRepo implements app.DocumentRepository. Every query is scoped by owner_id.
type DocumentRepo struct{ db *DB }

// NewDocumentRepo returns a DocumentRepo backed by db.
func NewDocumentRepo(db *DB) *DocumentRepo { return &DocumentRepo{db: db} }

const docColumns = `id, owner_id, blob_id, dedup_key, sealed_meta, size, compressed_size, stored_size, created_at`

type scanner interface{ Scan(dest ...any) error }

func scanDoc(s scanner) (domain.Document, error) {
	var (
		d  domain.Document
		ts int64
	)
	if err := s.Scan(&d.ID, &d.OwnerID, &d.BlobID, &d.DedupKey, &d.SealedMeta, &d.Size, &d.CompressedSize, &d.StoredSize, &ts); err != nil {
		return domain.Document{}, err
	}
	if len(d.DedupKey) == 0 {
		d.DedupKey = nil
	}
	d.CreatedAt = fromNanos(ts)
	return d, nil
}

// Create inserts d. An unknown owner violates the foreign key and returns an error. A d whose
// blob belongs to another document is inserted only while a document of the same owner still
// references that blob (checked in the same statement), otherwise domain.ErrNotFound.
func (r *DocumentRepo) Create(ctx context.Context, d domain.Document) error {
	return insertDocument(ctx, r.db.sql, d)
}

func insertDocument(ctx context.Context, db interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}, d domain.Document) error {
	blobID := d.StorageID()
	args := []any{d.ID, d.OwnerID, blobID, nullBytes(d.DedupKey), d.SealedMeta, d.Size, d.CompressedSize, d.StoredSize, toNanos(d.CreatedAt)}
	query := `INSERT INTO documents (` + docColumns + `) SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?`
	if blobID != d.ID {
		query += ` WHERE EXISTS (SELECT 1 FROM documents WHERE owner_id = ? AND blob_id = ?)`
		args = append(args, d.OwnerID, blobID)
	}
	res, err := db.ExecContext(ctx, query, args...)
	if err != nil {
		const sqliteConstraintTrigger = 1811
		var se *msqlite.Error
		if errors.As(err, &se) && se.Code() == sqliteConstraintTrigger && strings.Contains(se.Error(), "account_inactive") {
			return fmt.Errorf("create document: %w", domain.ErrAccountInactive)
		}
		return fmt.Errorf("create document: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("create document: %w", err)
	}
	if n == 0 {
		return fmt.Errorf("create deduplicated document: blob %s: %w", blobID, domain.ErrNotFound)
	}
	return nil
}

// Get returns the owner's document or domain.ErrNotFound.
func (r *DocumentRepo) Get(ctx context.Context, ownerID, id string) (domain.Document, error) {
	d, err := scanDoc(r.db.sql.QueryRowContext(ctx,
		`SELECT `+docColumns+` FROM documents WHERE owner_id = ? AND id = ?`, ownerID, id))
	if errors.Is(err, sql.ErrNoRows) {
		return domain.Document{}, fmt.Errorf("get document: %w", domain.ErrNotFound)
	}
	if err != nil {
		return domain.Document{}, fmt.Errorf("get document: %w", err)
	}
	return d, nil
}

// FindByDedupKey returns the owner's oldest document with dedupKey or domain.ErrNotFound.
func (r *DocumentRepo) FindByDedupKey(ctx context.Context, ownerID string, dedupKey []byte) (domain.Document, error) {
	if len(dedupKey) == 0 {
		return domain.Document{}, fmt.Errorf("find by dedup key: %w", domain.ErrNotFound)
	}
	d, err := scanDoc(r.db.sql.QueryRowContext(ctx,
		`SELECT `+docColumns+` FROM documents WHERE owner_id = ? AND dedup_key = ? ORDER BY created_at, id LIMIT 1`,
		ownerID, dedupKey))
	if errors.Is(err, sql.ErrNoRows) {
		return domain.Document{}, fmt.Errorf("find by dedup key: %w", domain.ErrNotFound)
	}
	if err != nil {
		return domain.Document{}, fmt.Errorf("find by dedup key: %w", err)
	}
	return d, nil
}

// List returns the owner's documents, newest first, then by id.
func (r *DocumentRepo) List(ctx context.Context, ownerID string) ([]domain.Document, error) {
	rows, err := r.db.sql.QueryContext(ctx,
		`SELECT `+docColumns+` FROM documents WHERE owner_id = ? ORDER BY created_at DESC, id`, ownerID)
	if err != nil {
		return nil, fmt.Errorf("list documents: %w", err)
	}
	defer rows.Close()
	out := []domain.Document{}
	for rows.Next() {
		d, err := scanDoc(rows)
		if err != nil {
			return nil, fmt.Errorf("list documents: %w", err)
		}
		out = append(out, d)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list documents: %w", err)
	}
	return out, nil
}

// Delete removes the owner's document and, in the same transaction, checks whether its blob
// is still referenced. It returns the blob id when it is not (the caller deletes the blob),
// "" otherwise, or domain.ErrNotFound.
func (r *DocumentRepo) Delete(ctx context.Context, ownerID, id string) (string, error) {
	var orphan string
	err := r.db.inTx(ctx, func(tx *sql.Tx) error {
		var err error
		orphan, err = deleteDocument(ctx, tx, ownerID, id)
		return err
	})
	if err != nil {
		return "", err
	}
	return orphan, nil
}

func deleteDocument(ctx context.Context, tx *sql.Tx, ownerID, id string) (string, error) {
	var blobID string
	err := tx.QueryRowContext(ctx,
		`DELETE FROM documents WHERE owner_id = ? AND id = ? RETURNING blob_id`, ownerID, id).Scan(&blobID)
	if errors.Is(err, sql.ErrNoRows) {
		return "", fmt.Errorf("delete document: %w", domain.ErrNotFound)
	}
	if err != nil {
		return "", fmt.Errorf("delete document: %w", err)
	}
	if blobID == "" {
		blobID = id
	}
	var shared bool
	if err := tx.QueryRowContext(ctx,
		`SELECT EXISTS (SELECT 1 FROM documents WHERE blob_id = ?)`, blobID).Scan(&shared); err != nil {
		return "", fmt.Errorf("delete document: count blob references: %w", err)
	}
	if shared {
		return "", nil
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO pending_blobs(blob_id, owner_id) VALUES (?, ?)
		ON CONFLICT(blob_id) DO NOTHING`, blobID, ownerID); err != nil {
		return "", fmt.Errorf("queue orphan blob: %w", err)
	}
	return blobID, nil
}

// Usage sums the owner's document count and original bytes, and the stored bytes of each
// distinct blob once.
func (r *DocumentRepo) Usage(ctx context.Context, ownerID string) (domain.Usage, error) {
	var u domain.Usage
	err := r.db.sql.QueryRowContext(ctx,
		`SELECT COUNT(*), COALESCE(SUM(size), 0),
		        (SELECT COALESCE(SUM(s), 0) FROM
		            (SELECT MAX(stored_size) AS s FROM documents WHERE owner_id = ? GROUP BY blob_id))
		 FROM documents WHERE owner_id = ?`,
		ownerID, ownerID).Scan(&u.Documents, &u.OriginalBytes, &u.StoredBytes)
	if err != nil {
		return domain.Usage{}, fmt.Errorf("usage: %w", err)
	}
	return u, nil
}

// Ping checks the database is reachable.
func (r *DocumentRepo) Ping(ctx context.Context) error {
	if err := r.db.sql.PingContext(ctx); err != nil {
		return fmt.Errorf("ping: %w", err)
	}
	return nil
}
