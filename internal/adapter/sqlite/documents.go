package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/KauaMelchioretto/filebox-backend/internal/domain"
)

// DocumentRepo implements app.DocumentRepository. Every query is scoped by owner_id.
type DocumentRepo struct{ db *DB }

// NewDocumentRepo returns a DocumentRepo backed by db.
func NewDocumentRepo(db *DB) *DocumentRepo { return &DocumentRepo{db: db} }

const docColumns = `id, owner_id, sealed_meta, size, compressed_size, stored_size, created_at`

type scanner interface{ Scan(dest ...any) error }

func scanDoc(s scanner) (domain.Document, error) {
	var (
		d  domain.Document
		ts int64
	)
	if err := s.Scan(&d.ID, &d.OwnerID, &d.SealedMeta, &d.Size, &d.CompressedSize, &d.StoredSize, &ts); err != nil {
		return domain.Document{}, err
	}
	d.CreatedAt = fromNanos(ts)
	return d, nil
}

// Create inserts d. An unknown owner violates the foreign key and returns an error.
func (r *DocumentRepo) Create(ctx context.Context, d domain.Document) error {
	_, err := r.db.sql.ExecContext(ctx,
		`INSERT INTO documents (`+docColumns+`) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		d.ID, d.OwnerID, d.SealedMeta, d.Size, d.CompressedSize, d.StoredSize, toNanos(d.CreatedAt))
	if err != nil {
		return fmt.Errorf("create document: %w", err)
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

// Delete removes the owner's document or returns domain.ErrNotFound.
func (r *DocumentRepo) Delete(ctx context.Context, ownerID, id string) error {
	res, err := r.db.sql.ExecContext(ctx, `DELETE FROM documents WHERE owner_id = ? AND id = ?`, ownerID, id)
	if err != nil {
		return fmt.Errorf("delete document: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("delete document: %w", err)
	}
	if n == 0 {
		return fmt.Errorf("delete document: %w", domain.ErrNotFound)
	}
	return nil
}

// Usage sums the owner's document count, original bytes and stored bytes.
func (r *DocumentRepo) Usage(ctx context.Context, ownerID string) (domain.Usage, error) {
	var u domain.Usage
	err := r.db.sql.QueryRowContext(ctx,
		`SELECT COUNT(*), COALESCE(SUM(size), 0), COALESCE(SUM(stored_size), 0) FROM documents WHERE owner_id = ?`,
		ownerID).Scan(&u.Documents, &u.OriginalBytes, &u.StoredBytes)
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
