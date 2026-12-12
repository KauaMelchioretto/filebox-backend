package app

import (
	"context"
	"errors"
	"io"
	"time"

	"github.com/compsteam/filebox-backend/internal/domain"
)

// This file fixes the use-case API that internal/adapter/httpapi drives. Bodies are
// implemented test-first; the signatures and documented behaviour are the contract.

var errNotImplemented = errors.New("not implemented")

// Limits configures the document use cases.
type Limits struct {
	MaxUploadBytes   int64         // max original (uncompressed) bytes per document; 0 = unlimited
	QuotaBytes       int64         // max stored bytes per user; 0 = unlimited
	MinFreeBytes     uint64        // refuse/abort writes that would leave less free space
	ChunkSize        int64         // resumable upload chunk size
	UploadTTL        time.Duration // idle time after which an upload session is discarded
	MaxUploadsUser   int           // concurrent upload sessions per user
	MaxUploadsGlobal int           // concurrent upload sessions overall
	TicketTTL        time.Duration
}

// AuthConfig configures authentication.
type AuthConfig struct {
	SessionMaxAge   time.Duration // absolute token lifetime
	MaxFailures     int           // failed logins per nickname before lock-out
	LockoutBase     time.Duration // first lock-out; doubles per further failure, capped at LockoutMax
	LockoutMax      time.Duration
}

// LoginResult is what a successful login returns.
type LoginResult struct {
	Token     string
	ExpiresAt time.Time
}

// AuthService registers users, logs them in and resolves tokens to sessions.
type AuthService struct {
	Users    UserRepository
	Hasher   PasswordHasher
	Keys     KeyManager
	Sessions SessionStore
	Clock    Clock
	Config   AuthConfig
}

// Register validates the credentials, hashes the password, creates and wraps a new DEK and
// stores the user. Errors: domain.ErrInvalidInput, domain.ErrNicknameTaken.
func (s *AuthService) Register(ctx context.Context, nickname, password string) (domain.User, error) {
	return domain.User{}, errNotImplemented
}

// Login verifies the password, unwraps the DEK and creates a session. Unknown nickname and
// wrong password both return domain.ErrInvalidCredentials, after doing comparable work.
// After Config.MaxFailures consecutive failures for a nickname it returns *domain.RetryAfterError
// until the lock-out passes; a success resets the counter.
func (s *AuthService) Login(ctx context.Context, nickname, password string) (LoginResult, error) {
	return LoginResult{}, errNotImplemented
}

// Authenticate resolves a bearer token. Errors: domain.ErrUnauthorized.
func (s *AuthService) Authenticate(ctx context.Context, token string) (domain.Session, error) {
	return domain.Session{}, errNotImplemented
}

// Logout revokes the token. Unknown tokens are ignored.
func (s *AuthService) Logout(ctx context.Context, token string) {}

// UploadInput describes an incoming document stream.
type UploadInput struct {
	Name     string
	MimeType string          // defaults to application/octet-stream
	Encoding domain.Encoding // how Body is compressed on the wire
	Size     int64           // declared original size, -1 if unknown; enforced when >= 0
	SHA256   string          // expected hex SHA-256 of the original bytes; "" to skip
}

// UploadState is the progress of a resumable upload.
type UploadState struct {
	ID            string
	ChunkSize     int64
	NextIndex     int
	ReceivedBytes int64
	ExpiresAt     time.Time
}

// Content is a document stream ready to send. Exactly one representation is returned:
// when Encoding is domain.EncodingZstd, Body is the stored zstd stream and Length is
// CompressedSize; otherwise Body is the original bytes and Length is Size.
type Content struct {
	Document domain.DocumentView
	Encoding domain.Encoding
	Length   int64
	Body     io.ReadCloser
}

// DocumentService stores, lists, streams and deletes a user's documents.
//
// Store pipeline (all streaming, constant memory, no temporary plaintext on disk):
//
//	wire bytes -> [decode gzip/zstd if needed] -> SHA-256 + size counter (original bytes)
//	stored zstd stream = client's zstd as is (verified by decoding it in parallel) or zstd(original)
//	zstd stream -> Sealer.SealWriter -> BlobStore writer -> Commit -> DocumentRepository.Create
//
// Any failure aborts the blob; a repository failure after Commit deletes the blob.
type DocumentService struct {
	Docs       DocumentRepository
	Blobs      BlobStore
	Sealer     Sealer
	Compressor Compressor
	Tickets    TicketStore
	Clock      Clock
	Limits     Limits
}

// Upload stores body as a new document owned by the session's user.
// Errors: domain.ErrInvalidInput, ErrUnsupportedEncoding, ErrPayloadTooLarge (original bytes over
// Limits.MaxUploadBytes or over a declared Size), ErrChecksumMismatch, ErrInsufficientStorage,
// ErrQuotaExceeded.
func (s *DocumentService) Upload(ctx context.Context, sess domain.Session, in UploadInput, body io.Reader) (domain.DocumentView, error) {
	return domain.DocumentView{}, errNotImplemented
}

// List returns the user's documents, newest first, decrypted.
func (s *DocumentService) List(ctx context.Context, sess domain.Session) ([]domain.DocumentView, error) {
	return nil, errNotImplemented
}

// Get returns one document. Errors: domain.ErrNotFound (also for other users' documents).
func (s *DocumentService) Get(ctx context.Context, sess domain.Session, id string) (domain.DocumentView, error) {
	return domain.DocumentView{}, errNotImplemented
}

// Delete removes the row and the blob. Errors: domain.ErrNotFound.
func (s *DocumentService) Delete(ctx context.Context, sess domain.Session, id string) error {
	return errNotImplemented
}

// Usage returns the user's usage with QuotaBytes filled from Limits.
func (s *DocumentService) Usage(ctx context.Context, sess domain.Session) (domain.Usage, error) {
	return domain.Usage{}, errNotImplemented
}

// Open streams a document. acceptZstd selects the stored zstd representation.
// Errors: domain.ErrNotFound. Body reads fail with domain.ErrCorrupt on damaged blobs.
func (s *DocumentService) Open(ctx context.Context, sess domain.Session, id string, acceptZstd bool) (Content, error) {
	return Content{}, errNotImplemented
}

// CreateTicket creates a single-use ticket for one of the user's documents.
func (s *DocumentService) CreateTicket(ctx context.Context, sess domain.Session, id string) (string, time.Time, error) {
	return "", time.Time{}, errNotImplemented
}

// OpenTicket redeems a ticket and streams the document. Errors: domain.ErrNotFound.
func (s *DocumentService) OpenTicket(ctx context.Context, ticket string, acceptZstd bool) (Content, error) {
	return Content{}, errNotImplemented
}

// UploadService runs resumable, chunked uploads on top of DocumentService.Upload: each upload
// session feeds an io.Pipe consumed by a goroutine running Upload. A chunk is read fully
// (at most ChunkSize bytes), checked against its optional SHA-256, then written to the pipe,
// so a failed chunk request never leaves partial bytes in the stream.
type UploadService struct {
	Documents *DocumentService
	Clock     Clock
	Limits    Limits
}

// Create starts an upload session. Errors: ErrInvalidInput, ErrUnsupportedEncoding,
// ErrPayloadTooLarge (declared size), ErrTooManyUploads, ErrInsufficientStorage.
func (s *UploadService) Create(ctx context.Context, sess domain.Session, in UploadInput) (UploadState, error) {
	return UploadState{}, errNotImplemented
}

// State returns progress. Errors: ErrNotFound (unknown, expired or another user's upload).
func (s *UploadService) State(ctx context.Context, sess domain.Session, id string) (UploadState, error) {
	return UploadState{}, errNotImplemented
}

// PutChunk applies chunk index. index < NextIndex is acknowledged without effect;
// index > NextIndex returns *domain.OutOfOrderError. Errors also: ErrPayloadTooLarge (chunk over
// ChunkSize), ErrChecksumMismatch (chunk hash), any error the pipeline already failed with.
func (s *UploadService) PutChunk(ctx context.Context, sess domain.Session, id string, index int, chunkSHA256 string, body io.Reader) (UploadState, error) {
	return UploadState{}, errNotImplemented
}

// Complete closes the stream and returns the stored document. sha256 ("" to skip) overrides
// the one given at Create. Errors: ErrChecksumMismatch and any pipeline error; the session is
// removed either way.
func (s *UploadService) Complete(ctx context.Context, sess domain.Session, id, sha256 string) (domain.DocumentView, error) {
	return domain.DocumentView{}, errNotImplemented
}

// Abort discards an upload. Errors: ErrNotFound.
func (s *UploadService) Abort(ctx context.Context, sess domain.Session, id string) error {
	return errNotImplemented
}

// Sweep aborts upload sessions idle for longer than Limits.UploadTTL; call it periodically.
func (s *UploadService) Sweep() {}
