package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/KauaMelchioretto/filebox-backend/internal/domain"
	msqlite "modernc.org/sqlite"
)

// sqliteConstraintUnique is SQLITE_CONSTRAINT_UNIQUE.
const sqliteConstraintUnique = 2067

// UserRepo implements app.UserRepository.
type UserRepo struct{ db *DB }

// NewUserRepo returns a UserRepo backed by db.
func NewUserRepo(db *DB) *UserRepo { return &UserRepo{db: db} }

// Create inserts u; a duplicate nickname (case-insensitive) yields domain.ErrNicknameTaken.
func (r *UserRepo) Create(ctx context.Context, u domain.User) error {
	_, err := r.db.sql.ExecContext(ctx,
		`INSERT INTO users (id, nickname, password_hash, wrapped_key, created_at) VALUES (?, ?, ?, ?, ?)`,
		u.ID, u.Nickname, u.PasswordHash, u.WrappedKey, toNanos(u.CreatedAt))
	if err != nil {
		var se *msqlite.Error
		if errors.As(err, &se) && se.Code() == sqliteConstraintUnique {
			return fmt.Errorf("create user: %w", domain.ErrNicknameTaken)
		}
		return fmt.Errorf("create user: %w", err)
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

func (r *UserRepo) get(ctx context.Context, where string, arg any) (domain.User, error) {
	var (
		u  domain.User
		ts int64
	)
	err := r.db.sql.QueryRowContext(ctx,
		`SELECT id, nickname, password_hash, wrapped_key, created_at FROM users `+where, arg).
		Scan(&u.ID, &u.Nickname, &u.PasswordHash, &u.WrappedKey, &ts)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.User{}, fmt.Errorf("get user: %w", domain.ErrNotFound)
	}
	if err != nil {
		return domain.User{}, fmt.Errorf("get user: %w", err)
	}
	u.CreatedAt = fromNanos(ts)
	return u, nil
}
