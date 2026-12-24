package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"github.com/KauaMelchioretto/filebox-backend/internal/domain"
)

type ConversionRepo struct{ db *DB }

func NewConversionRepo(db *DB) *ConversionRepo { return &ConversionRepo{db} }

func (r *ConversionRepo) Enqueue(ctx context.Context, j domain.Conversion) error {
	_, err := r.db.sql.ExecContext(ctx, `INSERT INTO conversions
 (id, owner_id, source_id, target, status, created_at,sheet) VALUES (?,?,?,?,'queued',?,?)`,
		j.ID, j.OwnerID, j.SourceID, j.Target, toNanos(j.CreatedAt), j.Sheet)
	return err
}

func (r *ConversionRepo) Get(ctx context.Context, owner, id string) (domain.Conversion, error) {
	var j domain.Conversion
	var warnings string
	var created, started, finished int64
	err := r.db.sql.QueryRowContext(ctx, `SELECT id,owner_id,source_id,target,status,error_code,created_at,started_at,finished_at,sheet,warnings
 FROM conversions WHERE owner_id=? AND id=?`, owner, id).Scan(&j.ID, &j.OwnerID, &j.SourceID, &j.Target, &j.Status, &j.ErrorCode, &created, &started, &finished, &j.Sheet, &warnings)
	if errors.Is(err, sql.ErrNoRows) {
		return j, domain.ErrNotFound
	}
	if err != nil {
		return j, err
	}
	if warnings != "" {
		j.Warnings = strings.Split(warnings, ",")
	}
	j.CreatedAt = fromNanos(created)
	if started != 0 {
		j.StartedAt = fromNanos(started)
	}
	if finished != 0 {
		j.FinishedAt = fromNanos(finished)
	}
	return j, nil
}

// Pending is called before serving requests, when all old sessions are gone.
func (r *ConversionRepo) Pending(ctx context.Context) ([]domain.Conversion, error) {
	rows, err := r.db.sql.QueryContext(ctx, `SELECT id,owner_id,status FROM conversions WHERE status IN ('queued','running')`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var pending []domain.Conversion
	for rows.Next() {
		var j domain.Conversion
		if err := rows.Scan(&j.ID, &j.OwnerID, &j.Status); err != nil {
			return nil, err
		}
		pending = append(pending, j)
	}
	return pending, rows.Err()
}

func (r *ConversionRepo) Start(ctx context.Context, j domain.Conversion, now time.Time) (bool, error) {
	res, err := r.db.sql.ExecContext(ctx, `UPDATE conversions SET status='running',started_at=?
 WHERE owner_id=? AND id=? AND status='queued'`, toNanos(now), j.OwnerID, j.ID)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

func (r *ConversionRepo) Fail(ctx context.Context, j domain.Conversion, code string, now time.Time) error {
	_, err := r.db.sql.ExecContext(ctx, `UPDATE conversions SET status='failed',error_code=?,finished_at=?
 WHERE owner_id=? AND id=? AND status IN ('queued','running')`, code, toNanos(now), j.OwnerID, j.ID)
	return err
}

// Complete publishes the output and transitions the job atomically, including
// for shared blobs. Recheck ownership and quotas after concurrent uploads.
func (r *ConversionRepo) Complete(ctx context.Context, d domain.Document, defaultLimit int, quota int64, now time.Time, warnings []string) error {
	tx, err := r.db.sql.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `UPDATE conversions SET status='succeeded',finished_at=?,warnings=?
 WHERE owner_id=? AND id=? AND status='running' AND EXISTS
 (SELECT 1 FROM documents WHERE owner_id=conversions.owner_id AND id=conversions.source_id)`, toNanos(now), strings.Join(warnings, ","), d.OwnerID, d.ID)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return domain.ErrNotFound
	}
	if err := insertDocument(ctx, tx, d); err != nil {
		return err
	}
	var limit, count int
	err = tx.QueryRowContext(ctx, `SELECT CASE WHEN role='admin' THEN -1 ELSE coalesce(max_documents,?) END,
 (SELECT count(*) FROM documents WHERE owner_id=?) FROM users WHERE id=?`, defaultLimit, d.OwnerID, d.OwnerID).Scan(&limit, &count)
	if err != nil {
		return err
	}
	if limit >= 0 && count > limit {
		return domain.ErrQuotaExceeded
	}
	if quota > 0 {
		var used int64
		err = tx.QueryRowContext(ctx, `SELECT sum(s) FROM (SELECT max(stored_size) AS s FROM documents WHERE owner_id=? GROUP BY blob_id)`, d.OwnerID).Scan(&used)
		if err != nil {
			return err
		}
		if used > quota {
			return domain.ErrQuotaExceeded
		}
	}
	return tx.Commit()
}

func (r *ConversionRepo) Prune(ctx context.Context, before time.Time) error {
	_, err := r.db.sql.ExecContext(ctx, `DELETE FROM conversions WHERE finished_at>0 AND finished_at<?`, toNanos(before))
	return err
}
