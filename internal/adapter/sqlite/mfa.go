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

type MFARepo struct{ db *DB }

var _ app.MFARepository = (*MFARepo)(nil)

func NewMFARepo(db *DB) *MFARepo { return &MFARepo{db} }

const factorColumns = `id, user_id, sealed_secret, key_version, confirmed_at, last_step`

func scanFactor(s scanner) (domain.MFAFactor, error) {
	var f domain.MFAFactor
	var confirmed int64
	if err := s.Scan(&f.ID, &f.UserID, &f.SealedSecret, &f.KeyVersion, &confirmed, &f.LastStep); err != nil {
		return domain.MFAFactor{}, err
	}
	f.ConfirmedAt = fromNanos(confirmed)
	return f, nil
}

func (r *MFARepo) Factor(ctx context.Context, userID string) (domain.MFAFactor, error) {
	f, err := scanFactor(r.db.sql.QueryRowContext(ctx, `SELECT `+factorColumns+` FROM mfa_factors WHERE user_id = ?`, userID))
	if errors.Is(err, sql.ErrNoRows) {
		return domain.MFAFactor{}, domain.ErrNotFound
	}
	if err != nil {
		return domain.MFAFactor{}, fmt.Errorf("read factor: %w", err)
	}
	return f, nil
}

func (r *MFARepo) Activate(ctx context.Context, f domain.MFAFactor, replaces string, codeHashes [][]byte) error {
	return r.db.inTx(ctx, func(tx *sql.Tx) error {
		if replaces != "" {
			if err := changeOne(ctx, tx, domain.ErrMFAAlreadyEnabled, `DELETE FROM mfa_factors WHERE user_id = ? AND id = ?`, f.UserID, replaces); err != nil {
				return fmt.Errorf("replace factor: %w", err)
			}
		}
		if err := changeOne(ctx, tx, domain.ErrMFAAlreadyEnabled, `
			INSERT INTO mfa_factors (`+factorColumns+`)
			VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(user_id) DO NOTHING`,
			f.ID, f.UserID, f.SealedSecret, f.KeyVersion, toNanos(f.ConfirmedAt), f.LastStep); err != nil {
			return fmt.Errorf("activate factor: %w", err)
		}
		if err := insertCodes(ctx, tx, f.ID, codeHashes); err != nil {
			return err
		}
		if err := setReminder(ctx, tx, f.UserID, time.Time{}); err != nil {
			return err
		}
		return guardKeys(ctx, tx, f.UserID)
	})
}

func insertCodes(ctx context.Context, tx *sql.Tx, factorID string, hashes [][]byte) error {
	stmt, err := tx.PrepareContext(ctx, `INSERT INTO mfa_recovery_codes(factor_id,code_hash) VALUES(?,?)`)
	if err != nil {
		return fmt.Errorf("prepare recovery codes: %w", err)
	}
	defer stmt.Close()
	for _, hash := range hashes {
		if _, err := stmt.ExecContext(ctx, factorID, hash); err != nil {
			return fmt.Errorf("save recovery code: %w", err)
		}
	}
	return nil
}

func (r *MFARepo) AdvanceStep(ctx context.Context, userID, factorID string, step int64) error {
	err := changeOne(ctx, r.db.sql, domain.ErrInvalidCode, `
		UPDATE mfa_factors SET last_step = ?
		WHERE user_id = ? AND id = ? AND last_step < ?`, step, userID, factorID, step)
	if err != nil {
		return fmt.Errorf("advance TOTP step: %w", err)
	}
	return nil
}

func (r *MFARepo) ConsumeRecoveryCode(ctx context.Context, userID, factorID string, hash []byte, at time.Time) (int, error) {
	var left int
	err := r.db.inTx(ctx, func(tx *sql.Tx) error {
		err := changeOne(ctx, tx, domain.ErrInvalidCode, `
			UPDATE mfa_recovery_codes SET consumed_at = ?
			WHERE factor_id = ? AND code_hash = ? AND consumed_at IS NULL
			AND factor_id = (SELECT id FROM mfa_factors WHERE user_id = ?)`, toNanos(at), factorID, hash, userID)
		if err != nil {
			return fmt.Errorf("consume recovery code: %w", err)
		}
		if err := tx.QueryRowContext(ctx, countUnusedCodes, userID).Scan(&left); err != nil {
			return fmt.Errorf("count recovery codes: %w", err)
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return left, nil
}

const countUnusedCodes = `SELECT count(*) FROM mfa_recovery_codes
 WHERE factor_id = (SELECT id FROM mfa_factors WHERE user_id = ?) AND consumed_at IS NULL`

func (r *MFARepo) RecoveryCodesLeft(ctx context.Context, userID string) (int, error) {
	var left int
	if err := r.db.sql.QueryRowContext(ctx, countUnusedCodes, userID).Scan(&left); err != nil {
		return 0, fmt.Errorf("count recovery codes: %w", err)
	}
	return left, nil
}

func (r *MFARepo) ReplaceRecoveryCodes(ctx context.Context, userID, factorID string, codeHashes [][]byte) error {
	return r.db.inTx(ctx, func(tx *sql.Tx) error {
		var exists bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM mfa_factors WHERE user_id = ? AND id = ?)`, userID, factorID).Scan(&exists); err != nil {
			return fmt.Errorf("check factor: %w", err)
		}
		if !exists {
			return domain.ErrMFANotEnabled
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM mfa_recovery_codes WHERE factor_id = ?`, factorID); err != nil {
			return fmt.Errorf("clear recovery codes: %w", err)
		}
		return insertCodes(ctx, tx, factorID, codeHashes)
	})
}

func (r *MFARepo) Disable(ctx context.Context, userID, factorID string, remindAfter time.Time) error {
	return r.db.inTx(ctx, func(tx *sql.Tx) error {
		if err := changeOne(ctx, tx, domain.ErrMFANotEnabled, `DELETE FROM mfa_factors WHERE user_id = ? AND id = ?`, userID, factorID); err != nil {
			return fmt.Errorf("disable factor: %w", err)
		}
		if err := setReminder(ctx, tx, userID, remindAfter); err != nil {
			return err
		}
		return guardKeys(ctx, tx, userID)
	})
}

func (r *MFARepo) SetRemindAfter(ctx context.Context, userID string, at time.Time) error {
	return setReminder(ctx, r.db.sql, userID, at)
}

func setReminder(ctx context.Context, ex execer, userID string, at time.Time) error {
	if err := changeOne(ctx, ex, domain.ErrNotFound, `UPDATE users SET mfa_remind_after = ? WHERE id = ? AND status <> 'deleting'`, nullableTime(at), userID); err != nil {
		return fmt.Errorf("set MFA reminder: %w", err)
	}
	return nil
}

func (r *MFARepo) SignupCutoff(ctx context.Context) (time.Time, bool, error) {
	var since int64
	err := r.db.sql.QueryRowContext(ctx, `SELECT signup_cutoff FROM mfa_policy WHERE id = 1`).Scan(&since)
	if errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, false, nil
	}
	if err != nil {
		return time.Time{}, false, fmt.Errorf("read signup cutoff: %w", err)
	}
	return fromNanos(since), true, nil
}

func (r *MFARepo) StartSignupCutoff(ctx context.Context, at time.Time) (bool, error) {
	var started bool
	err := r.db.inTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `INSERT INTO mfa_policy(id,signup_cutoff) VALUES(1,?) ON CONFLICT(id) DO NOTHING`, toNanos(at))
		if err != nil {
			return fmt.Errorf("start signup cutoff: %w", err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return fmt.Errorf("start signup cutoff: %w", err)
		}
		if n == 0 {
			return nil
		}
		started = true
		return insertAudit(ctx, tx, domain.AuditEntry{At: at, Action: domain.AuditMFASignupCutoff, Result: domain.AuditResultOK})
	})
	return started && err == nil, err
}

func (r *MFARepo) FactorsWithOldKey(ctx context.Context, current int) ([]domain.MFAFactor, error) {
	rows, err := r.db.sql.QueryContext(ctx, `SELECT `+factorColumns+` FROM mfa_factors WHERE key_version <> ?`, current)
	if err != nil {
		return nil, fmt.Errorf("list factors with old key: %w", err)
	}
	defer rows.Close()
	var out []domain.MFAFactor
	for rows.Next() {
		f, err := scanFactor(rows)
		if err != nil {
			return nil, fmt.Errorf("scan old factor: %w", err)
		}
		out = append(out, f)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list factors with old key: %w", err)
	}
	return out, nil
}

func (r *MFARepo) Reseal(ctx context.Context, f domain.MFAFactor, sealed []byte, keyVersion int) error {
	_, err := r.db.sql.ExecContext(ctx, `
		UPDATE mfa_factors SET sealed_secret = ?, key_version = ?
		WHERE user_id = ? AND id = ? AND sealed_secret = ? AND key_version = ?`,
		sealed, keyVersion, f.UserID, f.ID, f.SealedSecret, f.KeyVersion)
	if err != nil {
		return fmt.Errorf("reseal factor: %w", err)
	}
	return nil
}

// changeOne maps a failed conditional write to the operation's domain error.
func changeOne(ctx context.Context, ex execer, miss error, query string, args ...any) error {
	res, err := ex.ExecContext(ctx, query, args...)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return miss
	}
	return nil
}
