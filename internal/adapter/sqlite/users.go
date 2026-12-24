package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/KauaMelchioretto/filebox-backend/internal/domain"
	msqlite "modernc.org/sqlite"
)

// sqliteConstraintUnique is SQLITE_CONSTRAINT_UNIQUE.
const sqliteConstraintUnique = 2067

const baseUserColumns = `id, nickname, password_hash, wrapped_key, created_at, role, max_documents, recovery_wrapped_key`
const userColumns = baseUserColumns + `, status, mfa_required_at_signup, mfa_remind_after`

// execer is what *sql.DB and *sql.Tx have in common for inserts.
type execer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

// UserRepo implements app.UserRepository.
type UserRepo struct{ db *DB }

// NewUserRepo returns a UserRepo backed by db.
func NewUserRepo(db *DB) *UserRepo { return &UserRepo{db: db} }

// Create inserts u; a duplicate nickname (case-insensitive) yields domain.ErrNicknameTaken.
func (r *UserRepo) Create(ctx context.Context, u domain.User) error {
	return r.db.inTx(ctx, func(tx *sql.Tx) error { return insertUser(ctx, tx, u) })
}

func insertUser(ctx context.Context, tx *sql.Tx, u domain.User) error {
	// The users_signup_cutoff trigger also enforces the policy when using defaults.
	query := `INSERT INTO users (` + baseUserColumns + `) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
	args := []any{u.ID, u.Nickname, u.PasswordHash, u.WrappedKey, toNanos(u.CreatedAt),
		string(u.Role.OrUser()), nullInt(u.MaxDocuments), nullBytes(u.RecoveryWrappedKey)}
	if u.Status != "" || u.MFARequiredAtSignup || !u.MFARemindAfter.IsZero() {
		query = `INSERT INTO users (` + userColumns + `) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
		args = append(args, u.Status.OrActive(), u.MFARequiredAtSignup, nullableTime(u.MFARemindAfter))
	}
	_, err := tx.ExecContext(ctx, query, args...)
	if err != nil {
		var se *msqlite.Error
		if errors.As(err, &se) && se.Code() == sqliteConstraintUnique {
			return fmt.Errorf("create user: %w", domain.ErrNicknameTaken)
		}
		return fmt.Errorf("create user: %w", err)
	}
	return guardKeys(ctx, tx, u.ID)
}

// CreateWithInvite consumes a usable invite and inserts u in one transaction.
func (r *UserRepo) CreateWithInvite(ctx context.Context, u domain.User, codeHash []byte, now time.Time) error {
	tx, err := r.db.sql.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.ExecContext(ctx,
		`UPDATE invites SET used_at = ? WHERE code_hash = ? AND used_at IS NULL AND revoked_at IS NULL AND expires_at > ?
		 AND NOT EXISTS (SELECT 1 FROM users WHERE id = invites.created_by AND status <> 'active')`,
		toNanos(now), codeHash, toNanos(now))
	if err != nil {
		return fmt.Errorf("claim invite: %w", err)
	}
	if n, err := res.RowsAffected(); err != nil {
		return fmt.Errorf("claim invite: %w", err)
	} else if n != 1 {
		return domain.ErrInvalidInvite
	}
	if err := insertUser(ctx, tx, u); err != nil {
		return err // the rollback leaves the invite unused
	}
	if _, err := tx.ExecContext(ctx, `UPDATE invites SET used_by = ? WHERE code_hash = ?`, u.ID, codeHash); err != nil {
		return fmt.Errorf("mark invite: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit: %w", err)
	}
	return nil
}

// GetByNickname finds a user by nickname, ignoring case.
func (r *UserRepo) GetByNickname(ctx context.Context, nickname string) (domain.User, error) {
	return r.get(ctx, `WHERE nickname = ?`, nickname)
}

// GetByID finds a user by id.
func (r *UserRepo) GetByID(ctx context.Context, id string) (domain.User, error) {
	return r.get(ctx, `WHERE id = ?`, id)
}

// List returns every user ordered by creation time, then id.
func (r *UserRepo) List(ctx context.Context) ([]domain.User, error) {
	rows, err := r.db.sql.QueryContext(ctx, `SELECT `+userColumns+` FROM users ORDER BY created_at, id`)
	if err != nil {
		return nil, fmt.Errorf("list users: %w", err)
	}
	defer rows.Close()
	var out []domain.User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, fmt.Errorf("list users: %w", err)
		}
		out = append(out, u)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list users: %w", err)
	}
	return out, nil
}

// SetMaxDocuments sets the user's document limit; nil resets it to the default.
func (r *UserRepo) SetMaxDocuments(ctx context.Context, id string, maxDocuments *int) error {
	return r.update(ctx, `UPDATE users SET max_documents = ? WHERE id = ?`, nullInt(maxDocuments), id)
}

// SetRole changes the user's role.
func (r *UserRepo) SetRole(ctx context.Context, id string, role domain.Role) error {
	if _, err := domain.ParseRole(string(role)); err != nil {
		return err
	}
	return r.update(ctx, `UPDATE users SET role = ? WHERE id = ?`, string(role), id)
}

// UpdateCredentials replaces the user's credentials with to while they still equal from,
// in one statement (atomic). No matching row returns domain.ErrInvalidCredentials.
func (r *UserRepo) UpdateCredentials(ctx context.Context, id string, from, to domain.Credentials) error {
	return r.db.inTx(ctx, func(tx *sql.Tx) error {
		err := changeOne(ctx, tx, domain.ErrInvalidCredentials,
			`UPDATE users SET password_hash = ?, wrapped_key = ?, recovery_wrapped_key = ?
			 WHERE id = ? AND status <> 'deleting' AND password_hash = ? AND wrapped_key IN (?, ?)
			 AND (recovery_wrapped_key IS ? OR recovery_wrapped_key IS ?)`,
			to.PasswordHash, to.WrappedKey, nullBytes(to.RecoveryWrappedKey),
			id, from.PasswordHash, from.WrappedKey, guarded(from.WrappedKey),
			nullBytes(from.RecoveryWrappedKey), nullBytes(guarded(from.RecoveryWrappedKey)))
		if err != nil {
			return fmt.Errorf("update credentials: %w", err)
		}
		return guardKeys(ctx, tx, id)
	})
}

// keyGuard precedes the wrapped keys of an account that is inactive or needs a second factor.
// Releases before schema 5 would sign it in with the password alone; they refuse a wrapped key
// of an unknown version, so going back to one of them keeps the account closed.
const keyGuard = 0x05

func guarded(key []byte) []byte {
	if len(key) == 0 {
		return nil
	}
	return append([]byte{keyGuard}, key...)
}

func unguarded(key []byte) []byte {
	if len(key) > 0 && key[0] == keyGuard {
		return key[1:]
	}
	return key
}

// guardKeys stores the keys of id as its state demands. Every transaction that changes the
// keys, the status or the factor of an account ends with it.
func guardKeys(ctx context.Context, tx *sql.Tx, id string) error {
	var key, recovery []byte
	var protected bool
	err := tx.QueryRowContext(ctx, `
		SELECT wrapped_key, recovery_wrapped_key, status = 'inactive' OR mfa_required_at_signup
		    OR EXISTS (SELECT 1 FROM mfa_factors WHERE user_id = users.id)
		FROM users WHERE id = ? AND status <> 'deleting'`, id).Scan(&key, &recovery, &protected)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("guard keys: %w", err)
	}
	key, recovery = unguarded(key), unguarded(recovery)
	if protected {
		key, recovery = guarded(key), guarded(recovery)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE users SET wrapped_key = ?, recovery_wrapped_key = ? WHERE id = ?`,
		key, nullBytes(recovery), id); err != nil {
		return fmt.Errorf("guard keys: %w", err)
	}
	return nil
}

// nullBytes stores an empty slice as NULL.
func nullBytes(b []byte) any {
	if len(b) == 0 {
		return nil
	}
	return b
}

func (r *UserRepo) update(ctx context.Context, query string, value any, id string) error {
	res, err := r.db.sql.ExecContext(ctx, query, value, id)
	if err != nil {
		return fmt.Errorf("update user: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("update user: %w", err)
	}
	if n == 0 {
		return fmt.Errorf("update user: %w", domain.ErrNotFound)
	}
	return nil
}

func (r *UserRepo) get(ctx context.Context, where string, arg any) (domain.User, error) {
	u, err := scanUser(r.db.sql.QueryRowContext(ctx, `SELECT `+userColumns+` FROM users `+where, arg))
	if errors.Is(err, sql.ErrNoRows) {
		return domain.User{}, fmt.Errorf("get user: %w", domain.ErrNotFound)
	}
	if err != nil {
		return domain.User{}, fmt.Errorf("get user: %w", err)
	}
	return u, nil
}

func scanUser(s scanner) (domain.User, error) {
	var (
		u        domain.User
		ts       int64
		role     string
		maxD     sql.NullInt64
		reminder sql.NullInt64
	)
	if err := s.Scan(&u.ID, &u.Nickname, &u.PasswordHash, &u.WrappedKey, &ts, &role, &maxD, &u.RecoveryWrappedKey,
		&u.Status, &u.MFARequiredAtSignup, &reminder); err != nil {
		return domain.User{}, err
	}
	u.WrappedKey, u.RecoveryWrappedKey = unguarded(u.WrappedKey), unguarded(u.RecoveryWrappedKey)
	if len(u.RecoveryWrappedKey) == 0 {
		u.RecoveryWrappedKey = nil
	}
	u.CreatedAt = fromNanos(ts)
	u.MFARemindAfter = optTime(reminder)
	u.Role = domain.Role(role)
	if maxD.Valid {
		n := int(maxD.Int64)
		u.MaxDocuments = &n
	}
	return u, nil
}

func nullableTime(t time.Time) sql.NullInt64 {
	return sql.NullInt64{Int64: toNanos(t), Valid: !t.IsZero()}
}

func nullInt(p *int) sql.NullInt64 {
	if p == nil {
		return sql.NullInt64{}
	}
	return sql.NullInt64{Int64: int64(*p), Valid: true}
}
