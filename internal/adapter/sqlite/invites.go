package sqlite

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/KauaMelchioretto/filebox-backend/internal/app"
	"github.com/KauaMelchioretto/filebox-backend/internal/domain"
)

// InviteRepo implements app.InviteRepository.
type InviteRepo struct{ db *DB }

// NewInviteRepo returns an InviteRepo backed by db.
func NewInviteRepo(db *DB) *InviteRepo { return &InviteRepo{db: db} }

// Create inserts inv. Only its code hash is stored. The creator must still be active, or an
// invite could outlive the account that was being deleted: domain.ErrUnauthorized.
func (r *InviteRepo) Create(ctx context.Context, inv domain.Invite) error {
	creator := nullString(inv.CreatedBy)
	err := changeOne(ctx, r.db.sql, domain.ErrUnauthorized, `
		INSERT INTO invites (id, code_hash, created_by, created_at, expires_at) SELECT ?, ?, ?, ?, ?
		WHERE ? IS NULL OR EXISTS (SELECT 1 FROM users WHERE id = ? AND status = 'active')`,
		inv.ID, inv.CodeHash, creator, toNanos(inv.CreatedAt), toNanos(inv.ExpiresAt), creator, creator)
	if err != nil {
		return fmt.Errorf("create invite: %w", err)
	}
	return nil
}

// List returns every invite, newest first, with the nickname of the user who used it.
func (r *InviteRepo) List(ctx context.Context) ([]app.InviteInfo, error) {
	rows, err := r.db.sql.QueryContext(ctx, `
		SELECT i.id, i.code_hash, i.created_by, i.created_at, i.expires_at, i.used_by, i.used_at, i.revoked_at, u.nickname,
		       COALESCE(c.status <> 'active', 0)
		FROM invites i LEFT JOIN users u ON u.id = i.used_by LEFT JOIN users c ON c.id = i.created_by
		ORDER BY i.created_at DESC, i.id`)
	if err != nil {
		return nil, fmt.Errorf("list invites: %w", err)
	}
	defer rows.Close()
	var out []app.InviteInfo
	for rows.Next() {
		var (
			info                    app.InviteInfo
			created, expires        int64
			createdBy, usedBy, nick sql.NullString
			usedAt, revokedAt       sql.NullInt64
		)
		inv := &info.Invite
		if err := rows.Scan(&inv.ID, &inv.CodeHash, &createdBy, &created, &expires, &usedBy, &usedAt, &revokedAt, &nick, &info.Suspended); err != nil {
			return nil, fmt.Errorf("list invites: %w", err)
		}
		inv.CreatedBy, inv.UsedBy, info.UsedByNickname = createdBy.String, usedBy.String, nick.String
		inv.CreatedAt, inv.ExpiresAt = fromNanos(created), fromNanos(expires)
		inv.UsedAt, inv.RevokedAt = optTime(usedAt), optTime(revokedAt)
		out = append(out, info)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list invites: %w", err)
	}
	return out, nil
}

// Revoke marks the invite revoked, keeping an earlier revocation time.
func (r *InviteRepo) Revoke(ctx context.Context, id string, at time.Time) error {
	res, err := r.db.sql.ExecContext(ctx,
		`UPDATE invites SET revoked_at = COALESCE(revoked_at, ?) WHERE id = ?`, toNanos(at), id)
	if err != nil {
		return fmt.Errorf("revoke invite: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("revoke invite: %w", err)
	}
	if n == 0 {
		return fmt.Errorf("revoke invite: %w", domain.ErrNotFound)
	}
	return nil
}

func nullString(s string) sql.NullString { return sql.NullString{String: s, Valid: s != ""} }

func optTime(n sql.NullInt64) time.Time {
	if !n.Valid {
		return time.Time{}
	}
	return fromNanos(n.Int64)
}
