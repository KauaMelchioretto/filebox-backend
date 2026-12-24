// Package app holds Filebox's use cases. It depends on domain and on the ports below;
// adapters in internal/adapter implement the ports, and internal/adapter/httpapi drives the use cases.
package app

import (
	"context"
	"io"
	"time"

	"github.com/KauaMelchioretto/filebox-backend/internal/domain"
)

// UserRepository persists users. Nicknames are unique case-insensitively.
type UserRepository interface {
	// Create returns domain.ErrNicknameTaken when the nickname (case-insensitive) exists.
	Create(ctx context.Context, u domain.User) error
	// GetByNickname matches case-insensitively; returns domain.ErrNotFound.
	GetByNickname(ctx context.Context, nickname string) (domain.User, error)
	// GetByID returns domain.ErrNotFound.
	GetByID(ctx context.Context, id string) (domain.User, error)
	// CreateWithInvite atomically consumes the invite whose code hash is codeHash (unused,
	// not revoked, expiring after now) and inserts u. An unusable invite returns
	// domain.ErrInvalidInvite; a duplicate nickname returns domain.ErrNicknameTaken and
	// leaves the invite unused.
	CreateWithInvite(ctx context.Context, u domain.User, codeHash []byte, now time.Time) error
	// List returns every user ordered by CreatedAt, then ID.
	List(ctx context.Context) ([]domain.User, error)
	// SetMaxDocuments sets (nil resets to the default) the user's document limit; domain.ErrNotFound.
	SetMaxDocuments(ctx context.Context, id string, maxDocuments *int) error
	// SetRole changes the user's role; domain.ErrNotFound.
	SetRole(ctx context.Context, id string, role domain.Role) error
	// UpdateCredentials atomically replaces the user's password hash, wrapped key and
	// recovery wrapped key with to, but only while they still equal from (compare-and-swap),
	// so two concurrent changes or two uses of one recovery key cannot both succeed.
	// A user that is missing or whose credentials changed returns domain.ErrInvalidCredentials.
	UpdateCredentials(ctx context.Context, id string, from, to domain.Credentials) error
}

// InviteRepository persists registration invites.
type InviteRepository interface {
	Create(ctx context.Context, inv domain.Invite) error
	// List returns every invite, newest first, with the nickname of the user who used it.
	List(ctx context.Context) ([]InviteInfo, error)
	// Revoke marks the invite revoked at at (keeping an earlier revocation); domain.ErrNotFound.
	Revoke(ctx context.Context, id string, at time.Time) error
}

// DocumentRepository persists document rows. Every read and delete is scoped by owner:
// a document of another owner behaves exactly like a missing one (domain.ErrNotFound).
type DocumentRepository interface {
	// Create inserts d. When d.BlobID differs from d.ID, d shares the blob of another
	// document of the same owner: the insert happens atomically only while such a document
	// still exists, otherwise it returns domain.ErrNotFound.
	Create(ctx context.Context, d domain.Document) error
	Get(ctx context.Context, ownerID, id string) (domain.Document, error)
	// FindByDedupKey returns one of the owner's documents with that dedup key; domain.ErrNotFound.
	FindByDedupKey(ctx context.Context, ownerID string, dedupKey []byte) (domain.Document, error)
	// List returns the owner's documents ordered by CreatedAt descending, then ID.
	List(ctx context.Context, ownerID string) ([]domain.Document, error)
	// Delete removes the owner's document in one transaction and returns the id of its blob
	// when no other document references it any more (the caller deletes that blob), or ""
	// when the blob is still shared. Errors: domain.ErrNotFound.
	Delete(ctx context.Context, ownerID, id string) (orphanBlobID string, err error)
	// Usage returns Documents, OriginalBytes and StoredBytes, counting each distinct blob
	// once (QuotaBytes is left 0).
	Usage(ctx context.Context, ownerID string) (domain.Usage, error)
	// Ping checks the database is reachable (readiness).
	Ping(ctx context.Context) error
}

// BlobWriter receives a blob's bytes. Nothing is visible to Open until Commit returns nil.
// Abort discards the bytes; calling Abort after Commit is a no-op. Both are idempotent.
type BlobWriter interface {
	io.Writer
	Commit() error
	Abort() error
}

// BlobStore keeps opaque blobs (already compressed and encrypted) by id.
type BlobStore interface {
	Create(ctx context.Context, id string) (BlobWriter, error)
	// Open returns domain.ErrNotFound for an unknown id.
	Open(ctx context.Context, id string) (io.ReadCloser, error)
	// Delete returns nil for an unknown id.
	Delete(ctx context.Context, id string) error
	// FreeBytes is the space available to the store's file system.
	FreeBytes() (uint64, error)
}

// PasswordHasher hashes passwords for authentication (Argon2id, encoded PHC string).
type PasswordHasher interface {
	Hash(password string) (string, error)
	// Verify returns (false, nil) for a wrong password; an error only for a malformed hash.
	Verify(password, encoded string) (bool, error)
}

// KeyManager creates and wraps per-user data keys (DEK).
type KeyManager interface {
	// NewDataKey returns 32 random bytes.
	NewDataKey() ([]byte, error)
	// Wrap seals dek with a key derived from password (Argon2id + random salt), bound to userID.
	Wrap(password, userID string, dek []byte) ([]byte, error)
	// Unwrap reverses Wrap; a wrong password or userID returns domain.ErrInvalidCredentials.
	Unwrap(password, userID string, wrapped []byte) ([]byte, error)
}

// Sealer encrypts a blob with a key derived from the user's DEK and the blob id, and a
// document's metadata with a key derived from the DEK and the document id, so blobs and
// metadata cannot be swapped between documents or users. A blob's id is the id of the
// document that wrote it (domain.Document.StorageID), shared by deduplicated documents.
type Sealer interface {
	// SealWriter encrypts everything written to the returned writer into dst. Close must be
	// called to write the final frame; it does not close dst.
	SealWriter(dst io.Writer, dek []byte, blobID string) (io.WriteCloser, error)
	// OpenReader decrypts src. Reads fail with domain.ErrCorrupt on tampering, reordering
	// or truncation. It derives its key before returning and does not retain dek, so the
	// caller may wipe dek while the reader is in use.
	OpenReader(src io.Reader, dek []byte, blobID string) (io.Reader, error)
	SealMeta(dek []byte, docID string, meta domain.DocumentMeta) ([]byte, error)
	// OpenMeta returns domain.ErrCorrupt when the sealed bytes do not authenticate.
	OpenMeta(dek []byte, docID string, sealed []byte) (domain.DocumentMeta, error)
	// DedupKey returns HMAC-SHA256(HKDF-SHA256(dek, info "filebox:dedup:v1"), contentSHA256):
	// a per-user keyed fingerprint of content whose SHA-256 is contentSHA256.
	DedupKey(dek, contentSHA256 []byte) ([]byte, error)
}

// Compressor produces and reads the zstd streams that are stored.
type Compressor interface {
	// NewZstdWriter compresses into dst; Close flushes but does not close dst.
	NewZstdWriter(dst io.Writer) (io.WriteCloser, error)
	// NewZstdReader decompresses src, refusing windows larger than the configured limit.
	NewZstdReader(src io.Reader) (io.ReadCloser, error)
	// NewGzipReader decompresses a gzip stream from src.
	NewGzipReader(src io.Reader) (io.ReadCloser, error)
}

// SessionStore keeps sessions in memory, keyed by an opaque bearer token.
type SessionStore interface {
	// Create stores s and returns a new random token (at least 32 bytes of entropy, base64url).
	Create(s domain.Session) (string, error)
	// Get returns domain.ErrUnauthorized for an unknown, revoked, idle-expired or expired token,
	// and refreshes the idle timer otherwise. The returned DEK must be a copy owned by the
	// caller: revoking the session never wipes it under a running request, and the caller
	// may wipe it when done.
	Get(token string) (domain.Session, error)
	Delete(token string)
	// SetReauth records a fresh full authentication at at; recovery tells that a recovery code
	// was used. Unknown tokens are ignored.
	SetReauth(token string, at time.Time, recovery bool)
	// DeleteUser revokes every session of userID except the one of exceptToken ("" keeps
	// none) and returns how many it revoked.
	DeleteUser(userID, exceptToken string) int
}

// TicketStore keeps single-use download tickets.
type TicketStore interface {
	Create(t domain.Ticket) (string, error)
	// Take returns and removes the ticket; domain.ErrNotFound when unknown, used or expired.
	Take(ticket string) (domain.Ticket, error)
	// DeleteUser and DeleteDocument revoke unused tickets and return how many.
	DeleteUser(userID string) int
	DeleteDocument(userID, documentID string) int
}

// Clock lets tests control time.
type Clock interface{ Now() time.Time }

// SystemClock is the real clock.
type SystemClock struct{}

// Now returns time.Now().
func (SystemClock) Now() time.Time { return time.Now() }
