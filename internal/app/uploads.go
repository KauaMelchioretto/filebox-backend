package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/KauaMelchioretto/filebox-backend/internal/domain"
)

const (
	defaultChunkSize = 8 << 20
	defaultUploadTTL = time.Hour
)

// errUploadAborted is what the pipeline of an aborted or expired upload reads.
var errUploadAborted = errors.New("upload aborted")

// UploadService runs resumable, chunked uploads on top of DocumentService.Upload: each upload
// session feeds an io.Pipe consumed by a goroutine running Upload. A chunk is read fully
// (at most ChunkSize bytes), checked against its optional SHA-256, then written to the pipe,
// so a failed chunk request never leaves partial bytes in the stream.
//
// Concurrency: the session table and each session's progress are guarded by one mutex;
// chunk writes and Complete are serialised per session by a one-slot semaphore that a
// waiting caller can give up on when its context ends. Abort, expiry and Sweep never wait
// for that semaphore: they close the pipe with an error, which unblocks any chunk write
// and makes the pipeline abort its blob. Every pipeline goroutine therefore ends, either at
// Complete's EOF or at that error. Limits.ChunkSize defaults to 8 MiB and Limits.UploadTTL
// to 1 h. The service must be used through a pointer and not copied after first use.
type UploadService struct {
	Documents *DocumentService
	Clock     Clock
	Limits    Limits

	mu      sync.Mutex
	uploads map[string]*uploadSession
}

// uploadSession is one resumable upload.
type uploadSession struct {
	id        string
	userID    string
	chunkSize int64

	// Guarded by UploadService.mu.
	next       int
	received   int64
	lastActive time.Time
	sha256     string // expected checksum of the original bytes; Complete may override it
	removed    bool

	turn   chan struct{} // one slot: serialises PutChunk and Complete
	pw     *io.PipeWriter
	cancel context.CancelFunc

	done chan struct{} // closed when the pipeline returned; view and err are then set
	view domain.DocumentView
	err  error
}

// Create starts an upload session. Errors: ErrInvalidInput, ErrUnsupportedEncoding,
// ErrPayloadTooLarge (declared size), ErrTooManyUploads, ErrInsufficientStorage,
// ErrQuotaExceeded (document limit reached; checked again when the pipeline starts).
// A quota that is already exhausted fails the pipeline at once, so the first PutChunk or
// Complete returns ErrQuotaExceeded.
func (s *UploadService) Create(ctx context.Context, sess domain.Session, in UploadInput) (UploadState, error) {
	in, err := s.Documents.prepare(in)
	if err != nil {
		return UploadState{}, err
	}
	if err := s.Documents.checkDocumentLimit(ctx, sess); err != nil {
		return UploadState{}, err
	}
	if err := s.Documents.checkFree(0); err != nil {
		return UploadState{}, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkLimitsLocked(sess.UserID); err != nil {
		return UploadState{}, err
	}
	pr, pw := io.Pipe()
	pctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	u := &uploadSession{
		id:         domain.NewID(),
		userID:     sess.UserID,
		chunkSize:  s.chunkSize(),
		lastActive: clockNow(s.Clock),
		sha256:     in.SHA256,
		turn:       make(chan struct{}, 1),
		pw:         pw,
		cancel:     cancel,
		done:       make(chan struct{}),
	}
	if s.uploads == nil {
		s.uploads = make(map[string]*uploadSession)
	}
	s.uploads[u.id] = u

	owner := sess
	owner.DEK = bytes.Clone(sess.DEK)
	expectSHA := func() string {
		s.mu.Lock()
		defer s.mu.Unlock()
		return u.sha256
	}
	go u.run(pctx, s.Documents, owner, in, pr, expectSHA)
	return s.stateLocked(u), nil
}

// run feeds the pipe to DocumentService.upload and records the outcome.
func (u *uploadSession) run(ctx context.Context, docs *DocumentService, sess domain.Session, in UploadInput, pr *io.PipeReader, expectSHA func() string) {
	defer close(u.done)
	defer u.cancel()
	defer clear(sess.DEK) // the pipeline's own copy (see Create)
	view, err := docs.upload(ctx, sess, in, pr, expectSHA)
	if err != nil {
		pr.CloseWithError(err) // unblocks a chunk being written
	} else {
		pr.Close()
	}
	u.view, u.err = view, err
}

// State returns progress. Errors: ErrNotFound (unknown, expired or another user's upload).
func (s *UploadService) State(ctx context.Context, sess domain.Session, id string) (UploadState, error) {
	u, err := s.lookup(sess, id)
	if err != nil {
		return UploadState{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stateLocked(u), nil
}

// PutChunk applies chunk index. index < NextIndex is acknowledged without effect;
// index > NextIndex returns *domain.OutOfOrderError. Errors also: ErrPayloadTooLarge (chunk over
// ChunkSize), ErrChecksumMismatch (chunk hash), any error the pipeline already failed with.
// A chunk that is too large or fails its checksum is not applied and the upload continues.
func (s *UploadService) PutChunk(ctx context.Context, sess domain.Session, id string, index int, chunkSHA256 string, body io.Reader) (UploadState, error) {
	if index < 0 {
		return UploadState{}, fmt.Errorf("%w: negative chunk index", domain.ErrInvalidInput)
	}
	want, err := normalizeSHA256(chunkSHA256)
	if err != nil {
		return UploadState{}, err
	}
	u, err := s.lookup(sess, id)
	if err != nil {
		return UploadState{}, err
	}
	if err := u.acquire(ctx); err != nil {
		return UploadState{}, err
	}
	defer u.release()

	s.mu.Lock()
	removed, next := u.removed, u.next
	s.mu.Unlock()
	if removed {
		return UploadState{}, domain.ErrNotFound
	}
	if err := u.failure(); err != nil {
		return UploadState{}, err
	}
	switch {
	case index < next:
		return s.state(u), nil
	case index > next:
		return UploadState{}, &domain.OutOfOrderError{Expected: next}
	}

	chunk, err := readChunk(body, u.chunkSize)
	if err != nil {
		return UploadState{}, err
	}
	if want != "" {
		sum := sha256.Sum256(chunk)
		if got := hex.EncodeToString(sum[:]); got != want {
			return UploadState{}, fmt.Errorf("%w: chunk %d: expected %s, got %s", domain.ErrChecksumMismatch, index, want, got)
		}
	}
	if _, err := u.pw.Write(chunk); err != nil {
		return UploadState{}, s.pipelineError(ctx, u)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	u.next++
	u.received += int64(len(chunk))
	u.lastActive = clockNow(s.Clock)
	return s.stateLocked(u), nil
}

// Complete closes the stream and returns the stored document. sha256 ("" to skip) overrides
// the one given at Create. Errors: ErrChecksumMismatch and any pipeline error; the session is
// removed either way. A malformed sha256 is ErrInvalidInput and leaves the session as it is.
// When ctx ends first, the pipeline is cancelled and ctx's error returned.
func (s *UploadService) Complete(ctx context.Context, sess domain.Session, id, sha256 string) (domain.DocumentView, error) {
	want, err := normalizeSHA256(sha256)
	if err != nil {
		return domain.DocumentView{}, err
	}
	u, err := s.lookup(sess, id)
	if err != nil {
		return domain.DocumentView{}, err
	}
	if err := u.acquire(ctx); err != nil {
		return domain.DocumentView{}, err
	}
	defer u.release()

	s.mu.Lock()
	if u.removed {
		s.mu.Unlock()
		return domain.DocumentView{}, domain.ErrNotFound
	}
	s.removeLocked(u)
	if want != "" {
		u.sha256 = want
	}
	s.mu.Unlock()

	u.pw.Close()
	select {
	case <-u.done:
		return u.view, u.err
	case <-ctx.Done():
		u.cancel()
		return domain.DocumentView{}, ctx.Err()
	}
}

// Abort discards an upload and waits (while ctx lasts) for its blob to be aborted.
// Errors: ErrNotFound.
func (s *UploadService) Abort(ctx context.Context, sess domain.Session, id string) error {
	u, err := s.lookup(sess, id)
	if err != nil {
		return err
	}
	s.mu.Lock()
	if u.removed {
		s.mu.Unlock()
		return domain.ErrNotFound
	}
	s.removeLocked(u)
	u.stop()
	s.mu.Unlock()

	select {
	case <-u.done:
	case <-ctx.Done():
	}
	return nil
}

// AbortUser aborts every upload of userID without waiting for the pipelines to finish.
func (s *UploadService) AbortUser(userID string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, u := range s.uploads {
		if u.userID == userID {
			s.removeLocked(u)
			u.stop()
			n++
		}
	}
	return n
}

// Sweep aborts upload sessions idle for longer than Limits.UploadTTL; call it periodically.
func (s *UploadService) Sweep() {
	at := clockNow(s.Clock)
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, u := range s.uploads {
		if s.expiredLocked(u, at) {
			s.removeLocked(u)
			u.stop()
		}
	}
}

// lookup returns sess's upload id and marks it active. An expired session is aborted.
func (s *UploadService) lookup(sess domain.Session, id string) (*uploadSession, error) {
	at := clockNow(s.Clock)
	s.mu.Lock()
	defer s.mu.Unlock()
	u := s.uploads[id]
	if u == nil || u.userID != sess.UserID {
		return nil, domain.ErrNotFound
	}
	if s.expiredLocked(u, at) {
		s.removeLocked(u)
		u.stop()
		return nil, domain.ErrNotFound
	}
	u.lastActive = at
	return u, nil
}

// pipelineError explains a failed pipe write: the upload was aborted (ErrNotFound) or the
// pipeline failed, in which case its error is returned once it has finished.
func (s *UploadService) pipelineError(ctx context.Context, u *uploadSession) error {
	s.mu.Lock()
	removed := u.removed
	s.mu.Unlock()
	if removed {
		return domain.ErrNotFound
	}
	select {
	case <-u.done:
	case <-ctx.Done():
		return ctx.Err()
	}
	if u.err == nil {
		return fmt.Errorf("upload %s: stream closed", u.id)
	}
	return u.err
}

func (s *UploadService) checkLimitsLocked(userID string) error {
	if g := s.Limits.MaxUploadsGlobal; g > 0 && len(s.uploads) >= g {
		return fmt.Errorf("%w: %d uploads in progress", domain.ErrTooManyUploads, len(s.uploads))
	}
	if limit := s.Limits.MaxUploadsUser; limit > 0 {
		n := 0
		for _, u := range s.uploads {
			if u.userID == userID {
				n++
			}
		}
		if n >= limit {
			return fmt.Errorf("%w: %d uploads in progress for this user", domain.ErrTooManyUploads, n)
		}
	}
	return nil
}

func (s *UploadService) removeLocked(u *uploadSession) {
	u.removed = true
	delete(s.uploads, u.id)
}

func (s *UploadService) expiredLocked(u *uploadSession, at time.Time) bool {
	return at.Sub(u.lastActive) > s.ttl()
}

func (s *UploadService) state(u *uploadSession) UploadState {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stateLocked(u)
}

func (s *UploadService) stateLocked(u *uploadSession) UploadState {
	return UploadState{
		ID:            u.id,
		ChunkSize:     u.chunkSize,
		NextIndex:     u.next,
		ReceivedBytes: u.received,
		ExpiresAt:     u.lastActive.Add(s.ttl()),
	}
}

func (s *UploadService) chunkSize() int64 {
	if s.Limits.ChunkSize > 0 {
		return s.Limits.ChunkSize
	}
	return defaultChunkSize
}

func (s *UploadService) ttl() time.Duration {
	if s.Limits.UploadTTL > 0 {
		return s.Limits.UploadTTL
	}
	return defaultUploadTTL
}

// acquire takes the session's turn, giving up when ctx ends.
func (u *uploadSession) acquire(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case u.turn <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (u *uploadSession) release() { <-u.turn }

// failure returns the pipeline's error when it has already finished, nil otherwise.
func (u *uploadSession) failure() error {
	select {
	case <-u.done:
		if u.err == nil {
			return fmt.Errorf("upload %s: stream closed", u.id)
		}
		return u.err
	default:
		return nil
	}
}

// stop aborts the pipeline without waiting: the blob is aborted when it reads the error.
func (u *uploadSession) stop() {
	u.cancel()
	u.pw.CloseWithError(errUploadAborted)
}

// readChunk reads all of r, refusing more than limit bytes with ErrPayloadTooLarge.
func readChunk(r io.Reader, limit int64) ([]byte, error) {
	var buf bytes.Buffer
	n, err := buf.ReadFrom(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, fmt.Errorf("read chunk: %w", err)
	}
	if n > limit {
		return nil, fmt.Errorf("%w: chunk larger than %d bytes", domain.ErrPayloadTooLarge, limit)
	}
	return buf.Bytes(), nil
}
