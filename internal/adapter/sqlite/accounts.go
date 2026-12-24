package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/KauaMelchioretto/filebox-backend/internal/app"
	"github.com/KauaMelchioretto/filebox-backend/internal/domain"
)

type AccountRepo struct{ db *DB }

var _ app.AccountRepository = (*AccountRepo)(nil)

func NewAccountRepo(db *DB) *AccountRepo { return &AccountRepo{db} }

func (r *AccountRepo) SetStatus(ctx context.Context, id string, status domain.UserStatus, e domain.AuditEntry) error {
	switch status {
	case domain.UserActive:
		e.Action = domain.AuditUserActivate
	case domain.UserInactive:
		e.Action = domain.AuditUserDeactivate
	default:
		return fmt.Errorf("set account status: %w", domain.ErrInvalidInput)
	}
	return r.changeStatus(ctx, id, status, e)
}

func (r *AccountRepo) BeginDeletion(ctx context.Context, id string, e domain.AuditEntry) error {
	e.Action = domain.AuditUserDelete
	if err := r.changeStatus(ctx, id, domain.UserDeleting, e); err != nil {
		return err
	}
	r.db.flush(ctx)
	return nil
}

func (r *AccountRepo) changeStatus(ctx context.Context, id string, status domain.UserStatus, e domain.AuditEntry) error {
	return r.db.inTx(ctx, func(tx *sql.Tx) error {
		// Only removing an active admin requires a second active admin.
		res, err := tx.ExecContext(ctx, `
			UPDATE users SET status = ?
			WHERE id = ? AND status <> ? AND status <> 'deleting'
			  AND (role <> 'admin' OR status <> 'active' OR EXISTS (
			    SELECT 1 FROM users WHERE id <> ? AND role = 'admin' AND status = 'active'))`,
			status, id, status, id)
		if err != nil {
			return fmt.Errorf("change account status: %w", err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return fmt.Errorf("change account status: %w", err)
		}
		if n == 0 {
			var current domain.UserStatus
			err := tx.QueryRowContext(ctx, `SELECT status FROM users WHERE id = ?`, id).Scan(&current)
			switch {
			case errors.Is(err, sql.ErrNoRows):
				return domain.ErrNotFound
			case err != nil:
				return fmt.Errorf("read account status: %w", err)
			case current == status:
				return nil
			case current == domain.UserDeleting:
				return domain.ErrAccountDeleting
			default:
				return domain.ErrLastAdmin
			}
		}
		if status == domain.UserDeleting {
			err = eraseAccount(ctx, tx, id, e.At)
		} else {
			err = guardKeys(ctx, tx, id)
		}
		if err != nil {
			return err
		}
		e.TargetUserID, e.Result = id, domain.AuditResultOK
		return insertAudit(ctx, tx, e)
	})
}

func eraseAccount(ctx context.Context, tx *sql.Tx, id string, at time.Time) error {
	// A running job can already have renamed its output to the job ID.
	_, err := tx.ExecContext(ctx, `
		INSERT INTO pending_blobs(blob_id, owner_id)
		SELECT blob_id, ? FROM (
		    SELECT blob_id FROM documents WHERE owner_id = ?
		    UNION SELECT id FROM conversions WHERE owner_id = ? AND status = 'running'
		) AS doomed
		WHERE NOT EXISTS (SELECT 1 FROM documents d WHERE d.blob_id = doomed.blob_id AND d.owner_id <> ?)
		ON CONFLICT(blob_id) DO NOTHING`, id, id, id, id)
	if err != nil {
		return fmt.Errorf("queue account blobs: %w", err)
	}
	for _, q := range []string{
		`UPDATE users SET password_hash = '', wrapped_key = x'', recovery_wrapped_key = NULL, mfa_remind_after = NULL WHERE id = ?`,
		`DELETE FROM mfa_factors WHERE user_id = ?`,
		`DELETE FROM conversions WHERE owner_id = ?`,
		`DELETE FROM documents WHERE owner_id = ?`,
	} {
		if _, err := tx.ExecContext(ctx, q, id); err != nil {
			return fmt.Errorf("erase account data: %w", err)
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE invites SET revoked_at = ? WHERE created_by = ? AND used_at IS NULL AND revoked_at IS NULL`, toNanos(at), id); err != nil {
		return fmt.Errorf("revoke account invites: %w", err)
	}
	return nil
}

func (r *AccountRepo) PendingBlobs(ctx context.Context, limit int) ([]app.PendingBlob, error) {
	rows, err := r.db.sql.QueryContext(ctx, `SELECT blob_id,owner_id FROM pending_blobs ORDER BY position LIMIT ?`, max(0, limit))
	if err != nil {
		return nil, fmt.Errorf("list pending blobs: %w", err)
	}
	defer rows.Close()
	var out []app.PendingBlob
	for rows.Next() {
		var b app.PendingBlob
		if err := rows.Scan(&b.BlobID, &b.OwnerID); err != nil {
			return nil, fmt.Errorf("scan pending blob: %w", err)
		}
		out = append(out, b)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list pending blobs: %w", err)
	}
	return out, nil
}

func (r *AccountRepo) PendingBlobsOf(ctx context.Context, ownerID string) (int, error) {
	var n int
	if err := r.db.sql.QueryRowContext(ctx, `SELECT count(*) FROM pending_blobs WHERE owner_id = ?`, ownerID).Scan(&n); err != nil {
		return 0, fmt.Errorf("count pending blobs: %w", err)
	}
	return n, nil
}

func (r *AccountRepo) BlobDeleted(ctx context.Context, blobID string) error {
	if _, err := r.db.sql.ExecContext(ctx, `DELETE FROM pending_blobs WHERE blob_id = ?`, blobID); err != nil {
		return fmt.Errorf("remove pending blob: %w", err)
	}
	return nil
}

func (r *AccountRepo) PostponeBlob(ctx context.Context, blobID string, at time.Time) error {
	if _, err := r.db.sql.ExecContext(ctx, `
		UPDATE pending_blobs SET position = (SELECT max(position) + 1 FROM pending_blobs),
		postponed_at = ? WHERE blob_id = ?`, toNanos(at), blobID); err != nil {
		return fmt.Errorf("postpone blob: %w", err)
	}
	return nil
}

func (r *AccountRepo) FinishDeletions(ctx context.Context, at time.Time) ([]string, error) {
	var ids []string
	err := r.db.inTx(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `
			DELETE FROM users WHERE status = 'deleting'
			AND NOT EXISTS (SELECT 1 FROM pending_blobs WHERE owner_id = users.id) RETURNING id`)
		if err != nil {
			return fmt.Errorf("finish deletions: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				return fmt.Errorf("scan deleted account: %w", err)
			}
			ids = append(ids, id)
		}
		if err := rows.Err(); err != nil {
			return fmt.Errorf("finish deletions: %w", err)
		}
		for _, id := range ids {
			if err := insertAudit(ctx, tx, domain.AuditEntry{At: at, TargetUserID: id, Action: domain.AuditUserDeleted, Result: domain.AuditResultOK}); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(ids) > 0 {
		r.db.flush(ctx)
	}
	return ids, nil
}

func (r *AccountRepo) DeleteDocument(ctx context.Context, ownerID, documentID string, e domain.AuditEntry) error {
	return r.db.inTx(ctx, func(tx *sql.Tx) error {
		if _, err := deleteDocument(ctx, tx, ownerID, documentID); err != nil {
			return err
		}
		e.TargetUserID, e.TargetDocumentID = ownerID, documentID
		e.Action, e.Result = domain.AuditDocumentDelete, domain.AuditResultOK
		return insertAudit(ctx, tx, e)
	})
}

func (r *AccountRepo) RecordAudit(ctx context.Context, e domain.AuditEntry) error {
	return insertAudit(ctx, r.db.sql, e)
}

func insertAudit(ctx context.Context, ex execer, e domain.AuditEntry) error {
	if e.ID == "" {
		e.ID = domain.NewID()
	}
	_, err := ex.ExecContext(ctx, `
		INSERT INTO admin_audit(id, at, actor_id, target_user_id, target_document_id, action, result, correlation_id)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		e.ID, toNanos(e.At), e.ActorID, e.TargetUserID, e.TargetDocumentID, e.Action, e.Result, e.CorrelationID)
	if err != nil {
		return fmt.Errorf("record audit: %w", err)
	}
	return nil
}
