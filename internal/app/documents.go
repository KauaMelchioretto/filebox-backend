package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"math"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/KauaMelchioretto/filebox-backend/internal/domain"
)

const (
	defaultMimeType = "application/octet-stream"
	maxMimeTypeLen  = 255
	// freeSpaceCheckInterval is how many stored bytes may be written between free-space checks.
	freeSpaceCheckInterval = 8 << 20
	// copyBufferSize is the buffer each upload or download stream uses.
	copyBufferSize   = 32 << 10
	defaultTicketTTL = time.Minute
)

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
	// Users, when set, enables the per-user document limit: the user row is read on every
	// upload, so a limit changed by an admin applies at once. Nil disables the limit.
	Users UserRepository
}

// DocumentLimit returns the session user's current document limit (see domain.User.DocumentLimit).
func (s *DocumentService) DocumentLimit(ctx context.Context, sess domain.Session) (limit int, unlimited bool, err error) {
	if s.Users == nil {
		return 0, true, nil
	}
	u, err := s.Users.GetByID(ctx, sess.UserID)
	if err != nil {
		return 0, false, fmt.Errorf("look up user: %w", err)
	}
	limit, unlimited = u.DocumentLimit(s.Limits.DefaultMaxDocuments)
	return limit, unlimited, nil
}

// checkDocumentLimit returns domain.ErrQuotaExceeded when the user already keeps as many
// documents as its limit allows. Concurrent uploads may overshoot the limit by the number
// of uploads in flight (at most Limits.MaxUploadsUser plus single-shot requests).
func (s *DocumentService) checkDocumentLimit(ctx context.Context, sess domain.Session) error {
	limit, unlimited, err := s.DocumentLimit(ctx, sess)
	if err != nil || unlimited {
		return err
	}
	u, err := s.Docs.Usage(ctx, sess.UserID)
	if err != nil {
		return fmt.Errorf("read usage: %w", err)
	}
	if u.Documents >= int64(limit) {
		return fmt.Errorf("%w: %d of %d documents stored", domain.ErrQuotaExceeded, u.Documents, limit)
	}
	return nil
}

// Upload stores body as a new document owned by the session's user.
// Errors: domain.ErrInvalidInput, ErrUnsupportedEncoding, ErrPayloadTooLarge (original bytes over
// Limits.MaxUploadBytes or over a declared Size), ErrChecksumMismatch, ErrInsufficientStorage,
// ErrQuotaExceeded.
//
// Free space is checked before the blob is created and again every 8 MiB written; the quota
// is checked before (current stored bytes) and on every write (current + this blob).
// A malformed gzip or zstd body, trailing bytes after a zstd stream and a declared Size that
// does not match the received bytes are domain.ErrInvalidInput.
func (s *DocumentService) Upload(ctx context.Context, sess domain.Session, in UploadInput, body io.Reader) (domain.DocumentView, error) {
	return s.upload(ctx, sess, in, body, func() string { return in.SHA256 })
}

// prepare validates in and fills its defaults; it does no I/O.
func (s *DocumentService) prepare(in UploadInput) (UploadInput, error) {
	if err := domain.ValidateFileName(in.Name); err != nil {
		return in, err
	}
	switch in.Encoding {
	case "":
		in.Encoding = domain.EncodingIdentity
	case domain.EncodingIdentity, domain.EncodingGzip, domain.EncodingZstd:
	default:
		return in, fmt.Errorf("%w: %q", domain.ErrUnsupportedEncoding, in.Encoding)
	}
	if in.MimeType == "" {
		in.MimeType = defaultMimeType
	}
	if len(in.MimeType) > maxMimeTypeLen || !utf8.ValidString(in.MimeType) || strings.ContainsFunc(in.MimeType, isControl) {
		return in, fmt.Errorf("%w: invalid mime type", domain.ErrInvalidInput)
	}
	if in.Size < -1 {
		return in, fmt.Errorf("%w: negative size", domain.ErrInvalidInput)
	}
	sum, err := normalizeSHA256(in.SHA256)
	if err != nil {
		return in, err
	}
	in.SHA256 = sum
	if limit := s.Limits.MaxUploadBytes; limit > 0 && in.Size > limit {
		return in, fmt.Errorf("%w: declared size %d exceeds the limit of %d bytes", domain.ErrPayloadTooLarge, in.Size, limit)
	}
	return in, nil
}

// upload runs the store pipeline. expectSHA is evaluated once the body has been read to EOF,
// which lets a resumable upload change the expected checksum at Complete.
func (s *DocumentService) upload(ctx context.Context, sess domain.Session, in UploadInput, body io.Reader, expectSHA func() string) (domain.DocumentView, error) {
	return s.store(ctx, sess, in, body, expectSHA, domain.NewID(), s.Docs.Create)
}

type createDocument func(context.Context, domain.Document) error

// store lets a conversion commit its job and document in one transaction.
func (s *DocumentService) store(ctx context.Context, sess domain.Session, in UploadInput, body io.Reader, expectSHA func() string, id string, create createDocument) (domain.DocumentView, error) {
	in, err := s.prepare(in)
	if err != nil {
		return domain.DocumentView{}, err
	}
	if err := s.checkDocumentLimit(ctx, sess); err != nil {
		return domain.DocumentView{}, err
	}
	used, err := s.checkQuota(ctx, sess.UserID)
	if err != nil {
		return domain.DocumentView{}, err
	}
	if err := s.checkFree(0); err != nil {
		return domain.DocumentView{}, err
	}

	bw, err := s.Blobs.Create(ctx, id)
	if err != nil {
		return domain.DocumentView{}, fmt.Errorf("create blob: %w", err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = bw.Abort()
		}
	}()

	sink := &blobSink{w: bw, svc: s, quotaLeft: -1, nextCheck: freeSpaceCheckInterval}
	if s.Limits.QuotaBytes > 0 {
		sink.quotaLeft = s.Limits.QuotaBytes - used
	}
	sealed, err := s.Sealer.SealWriter(sink, sess.DEK, id)
	if err != nil {
		return domain.DocumentView{}, fmt.Errorf("start sealing: %w", err)
	}
	zstdOut := &countingWriter{w: sealed}
	meter := &originalMeter{h: sha256.New(), declared: in.Size, limit: s.Limits.MaxUploadBytes}
	src := &bodyReader{ctx: ctx, r: body}

	if in.Encoding == domain.EncodingZstd {
		err = s.storeZstd(src, zstdOut, meter)
	} else {
		err = s.storeRecompressed(src, in.Encoding, zstdOut, meter)
	}
	if err == nil {
		if cerr := sealed.Close(); cerr != nil {
			err = fmt.Errorf("finish sealing: %w", cerr)
		}
	}
	if serr := sink.failure(); serr != nil {
		err = serr // storage errors (space, quota, I/O) explain whatever failed downstream
	}
	if err != nil {
		return domain.DocumentView{}, err
	}

	if in.Size >= 0 && meter.n != in.Size {
		return domain.DocumentView{}, fmt.Errorf("%w: declared size %d, received %d bytes", domain.ErrInvalidInput, in.Size, meter.n)
	}
	rawSum := meter.h.Sum(nil)
	sum := hex.EncodeToString(rawSum)
	if want := expectSHA(); want != "" && !strings.EqualFold(want, sum) {
		return domain.DocumentView{}, fmt.Errorf("%w: expected %s, got %s", domain.ErrChecksumMismatch, strings.ToLower(want), sum)
	}
	meta := domain.DocumentMeta{Name: in.Name, MimeType: in.MimeType, SHA256: sum}
	sealedMeta, err := s.Sealer.SealMeta(sess.DEK, id, meta)
	if err != nil {
		return domain.DocumentView{}, fmt.Errorf("seal metadata: %w", err)
	}
	dedupKey, err := s.Sealer.DedupKey(sess.DEK, rawSum)
	if err != nil {
		return domain.DocumentView{}, fmt.Errorf("dedup key: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return domain.DocumentView{}, err
	}
	doc := domain.Document{
		ID:             id,
		OwnerID:        sess.UserID,
		BlobID:         id,
		DedupKey:       dedupKey,
		SealedMeta:     sealedMeta,
		Size:           meter.n,
		CompressedSize: zstdOut.n,
		StoredSize:     sink.n,
		CreatedAt:      clockNow(s.Clock),
	}
	if v, ok, err := s.createDeduplicated(ctx, doc, meta, create); err != nil || ok {
		return v, err // on success the deferred Abort discards the new blob
	}

	if err := bw.Commit(); err != nil {
		return domain.DocumentView{}, fmt.Errorf("commit blob: %w", err)
	}
	committed = true
	if err := create(ctx, doc); err != nil {
		err = fmt.Errorf("create document: %w", err)
		if derr := s.Blobs.Delete(context.WithoutCancel(ctx), id); derr != nil {
			err = errors.Join(err, fmt.Errorf("delete orphan blob %s: %w", id, derr))
		}
		return domain.DocumentView{}, err
	}
	return newView(doc, meta), nil
}

// createDeduplicated stores doc pointing at the blob of an existing document of the same
// owner with the same dedup key, if there is one. ok is false when there is none or it
// vanished meanwhile (the repository refuses a reference to a blob nobody holds any more):
// the caller then commits its own blob.
func (s *DocumentService) createDeduplicated(ctx context.Context, doc domain.Document, meta domain.DocumentMeta, create createDocument) (domain.DocumentView, bool, error) {
	existing, err := s.Docs.FindByDedupKey(ctx, doc.OwnerID, doc.DedupKey)
	if errors.Is(err, domain.ErrNotFound) {
		return domain.DocumentView{}, false, nil
	}
	if err != nil {
		return domain.DocumentView{}, false, fmt.Errorf("find duplicate: %w", err)
	}
	doc.BlobID = existing.StorageID()
	doc.CompressedSize = existing.CompressedSize // the shared blob's stream, as served
	doc.StoredSize = existing.StoredSize
	err = create(ctx, doc)
	if errors.Is(err, domain.ErrNotFound) {
		return domain.DocumentView{}, false, nil
	}
	if err != nil {
		return domain.DocumentView{}, false, fmt.Errorf("create document: %w", err)
	}
	v := newView(doc, meta)
	v.Deduplicated = true
	return v, true, nil
}

// storeRecompressed handles identity and gzip bodies: the original bytes are metered and
// compressed to zstd, which is written to dst.
func (s *DocumentService) storeRecompressed(body *bodyReader, enc domain.Encoding, dst io.Writer, meter *originalMeter) error {
	var src io.Reader = body
	if enc == domain.EncodingGzip {
		gz, err := s.Compressor.NewGzipReader(body)
		if err != nil {
			return malformed(body, "gzip", err)
		}
		defer gz.Close()
		src = gz
	}
	zw, err := s.Compressor.NewZstdWriter(dst)
	if err != nil {
		return fmt.Errorf("start zstd: %w", err)
	}
	rerr, werr := pump(io.MultiWriter(meter, zw), src)
	if rerr != nil || werr != nil {
		_ = zw.Close() // release the encoder; the blob is aborted anyway
		if werr != nil {
			return werr
		}
		if enc == domain.EncodingGzip {
			return malformed(body, "gzip", rerr)
		}
		return rerr
	}
	if err := zw.Close(); err != nil {
		return fmt.Errorf("finish zstd: %w", err)
	}
	return nil
}

// storeZstd handles zstd bodies: the client's bytes are written to dst as is while a second
// goroutine decodes the same bytes, fed through an io.Pipe, to meter and validate them.
// Every body read happens on the calling goroutine, so a failure on either side stops both.
//
// The stored bytes are bounded too (zstdWireLimit of meter.limit): metering only the decoded
// bytes would let skippable frames, which decode to nothing, store any amount of data.
func (s *DocumentService) storeZstd(body *bodyReader, dst io.Writer, meter *originalMeter) error {
	pr, pw := io.Pipe()
	decoded := make(chan error, 1)
	go func() { decoded <- s.verifyZstd(pr, meter) }()

	wireLimit := zstdWireLimit(meter.limit)
	var mainErr error
	buf := make([]byte, copyBufferSize)
	for {
		n, rerr := body.Read(buf)
		if wireLimit > 0 && body.n > wireLimit {
			mainErr = fmt.Errorf("%w: zstd stream larger than %d bytes", domain.ErrPayloadTooLarge, wireLimit)
			break
		}
		if n > 0 {
			if _, err := dst.Write(buf[:n]); err != nil {
				mainErr = err
				break
			}
			if _, err := pw.Write(buf[:n]); err != nil {
				break // the decoder stopped; its result says why
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			mainErr = rerr
			break
		}
	}
	if mainErr != nil {
		pw.CloseWithError(mainErr)
	} else {
		pw.Close()
	}
	decErr := <-decoded
	if mainErr != nil {
		return mainErr
	}
	return decErr
}

// zstdWireSlack covers frame headers, checksums and small skippable frames on top of zstd's
// worst-case block expansion.
const zstdWireSlack = 1 << 20

// zstdWireLimit returns how many bytes a zstd stream whose content is at most limit bytes
// may take on the wire: limit + limit/256 (zstd's worst-case expansion, ZSTD_compressBound)
// + zstdWireSlack, saturating at math.MaxInt64. limit <= 0 (unlimited) returns 0.
func zstdWireLimit(limit int64) int64 {
	switch {
	case limit <= 0:
		return 0
	case limit > (math.MaxInt64-zstdWireSlack)/2:
		return math.MaxInt64
	}
	return limit + limit>>8 + zstdWireSlack
}

// verifyZstd decodes src into meter, then requires src to be fully consumed. It closes src
// before the decoder, so neither the writer nor a decoder reading ahead in its own
// goroutine can stay blocked on the pipe.
func (s *DocumentService) verifyZstd(src *io.PipeReader, meter *originalMeter) error {
	dec, err := s.Compressor.NewZstdReader(src)
	if err != nil {
		err = fmt.Errorf("%w: malformed zstd stream: %v", domain.ErrInvalidInput, err)
		src.CloseWithError(err)
		return err
	}
	err = drainZstd(src, dec, meter)
	if err != nil {
		src.CloseWithError(err)
	} else {
		src.Close()
	}
	_ = dec.Close()
	return err
}

// drainZstd copies the decoded stream into meter and then reads src to EOF; bytes the
// decoder did not consume mean trailing garbage.
func drainZstd(src io.Reader, dec io.Reader, meter *originalMeter) error {
	rerr, werr := pump(meter, dec)
	if werr != nil {
		return werr
	}
	if rerr != nil {
		return fmt.Errorf("%w: malformed zstd stream: %v", domain.ErrInvalidInput, rerr)
	}
	n, err := io.Copy(io.Discard, src)
	if err != nil {
		return fmt.Errorf("%w: malformed zstd stream: %v", domain.ErrInvalidInput, err)
	}
	if n > 0 {
		return fmt.Errorf("%w: %d bytes after the end of the zstd stream", domain.ErrInvalidInput, n)
	}
	return nil
}

// List returns the user's documents, newest first, decrypted.
func (s *DocumentService) List(ctx context.Context, sess domain.Session) ([]domain.DocumentView, error) {
	docs, err := s.Docs.List(ctx, sess.UserID)
	if err != nil {
		return nil, fmt.Errorf("list documents: %w", err)
	}
	views := make([]domain.DocumentView, 0, len(docs))
	for _, d := range docs {
		v, err := s.view(sess.DEK, d)
		if err != nil {
			return nil, err
		}
		views = append(views, v)
	}
	return views, nil
}

// Get returns one document. Errors: domain.ErrNotFound (also for other users' documents).
func (s *DocumentService) Get(ctx context.Context, sess domain.Session, id string) (domain.DocumentView, error) {
	_, v, err := s.load(ctx, sess.UserID, sess.DEK, id)
	return v, err
}

// Delete removes the row and, when no other document shares it, the blob.
// Errors: domain.ErrNotFound. The row goes first (in a transaction that also checks the
// blob's references), so a listing never shows a document whose blob is gone.
func (s *DocumentService) Delete(ctx context.Context, sess domain.Session, id string) error {
	if !domain.ValidID(id) {
		return domain.ErrNotFound
	}
	orphan, err := s.Docs.Delete(ctx, sess.UserID, id)
	if err != nil {
		return fmt.Errorf("delete document: %w", err)
	}
	if orphan == "" {
		return nil
	}
	if err := s.Blobs.Delete(context.WithoutCancel(ctx), orphan); err != nil {
		return fmt.Errorf("delete blob %s: %w", orphan, err)
	}
	return nil
}

// Usage returns the user's usage with QuotaBytes filled from Limits.
func (s *DocumentService) Usage(ctx context.Context, sess domain.Session) (domain.Usage, error) {
	u, err := s.Docs.Usage(ctx, sess.UserID)
	if err != nil {
		return domain.Usage{}, fmt.Errorf("usage: %w", err)
	}
	u.QuotaBytes = max(s.Limits.QuotaBytes, 0)
	return u, nil
}

// Open streams a document. acceptZstd selects the stored zstd representation.
// Errors: domain.ErrNotFound. Body reads fail with domain.ErrCorrupt on damaged blobs.
// Closing Body releases the blob.
func (s *DocumentService) Open(ctx context.Context, sess domain.Session, id string, acceptZstd bool) (Content, error) {
	return s.open(ctx, sess.UserID, sess.DEK, id, acceptZstd)
}

// CreateTicket creates a single-use ticket for one of the user's documents. The ticket holds
// a copy of the DEK and expires after Limits.TicketTTL. Errors: domain.ErrNotFound.
func (s *DocumentService) CreateTicket(ctx context.Context, sess domain.Session, id string) (string, time.Time, error) {
	if !domain.ValidID(id) {
		return "", time.Time{}, domain.ErrNotFound
	}
	if _, err := s.Docs.Get(ctx, sess.UserID, id); err != nil {
		return "", time.Time{}, fmt.Errorf("get document: %w", err)
	}
	ttl := s.Limits.TicketTTL
	if ttl <= 0 {
		ttl = defaultTicketTTL
	}
	t := domain.Ticket{
		UserID:     sess.UserID,
		DocumentID: id,
		DEK:        bytes.Clone(sess.DEK),
		ExpiresAt:  clockNow(s.Clock).Add(ttl),
	}
	ticket, err := s.Tickets.Create(t)
	if err != nil {
		clear(t.DEK) // the store did not take ownership of the copy
		return "", time.Time{}, fmt.Errorf("create ticket: %w", err)
	}
	return ticket, t.ExpiresAt, nil
}

// OpenTicket redeems a ticket and streams the document. Errors: domain.ErrNotFound.
func (s *DocumentService) OpenTicket(ctx context.Context, ticket string, acceptZstd bool) (Content, error) {
	t, err := s.Tickets.Take(ticket)
	if err != nil {
		return Content{}, fmt.Errorf("redeem ticket: %w", err)
	}
	// The ticket's DEK copy is ours now; open derives every key it needs before returning
	// (Sealer.OpenReader does not retain the DEK), so it can be wiped right after.
	defer clear(t.DEK)
	if !clockNow(s.Clock).Before(t.ExpiresAt) {
		return Content{}, fmt.Errorf("%w: ticket expired", domain.ErrNotFound)
	}
	// A request already running when the account was blocked can still have created a ticket.
	if s.Users != nil {
		u, err := s.Users.GetByID(ctx, t.UserID)
		if err != nil {
			return Content{}, fmt.Errorf("look up ticket owner: %w", err)
		}
		if u.Status.OrActive() != domain.UserActive {
			return Content{}, fmt.Errorf("%w: ticket owner is not active", domain.ErrNotFound)
		}
	}
	return s.open(ctx, t.UserID, t.DEK, t.DocumentID, acceptZstd)
}

// open streams owner's document id with dek.
func (s *DocumentService) open(ctx context.Context, ownerID string, dek []byte, id string, acceptZstd bool) (Content, error) {
	doc, view, err := s.load(ctx, ownerID, dek, id)
	if err != nil {
		return Content{}, err
	}
	blobID := doc.StorageID()
	rc, err := s.Blobs.Open(ctx, blobID)
	if err != nil {
		return Content{}, fmt.Errorf("open blob %s: %w", blobID, err)
	}
	plain, err := s.Sealer.OpenReader(rc, dek, blobID)
	if err != nil {
		_ = rc.Close()
		return Content{}, fmt.Errorf("open sealed blob %s: %w", blobID, err)
	}
	if acceptZstd {
		return Content{
			Document: view,
			Encoding: domain.EncodingZstd,
			Length:   doc.CompressedSize,
			Body:     &zstdBody{r: plain, blob: rc},
		}, nil
	}
	sealed := &errRecorder{r: plain}
	dec, err := s.Compressor.NewZstdReader(sealed)
	if err != nil {
		_ = rc.Close()
		return Content{}, fmt.Errorf("%w: %v", domain.ErrCorrupt, err)
	}
	return Content{
		Document: view,
		Encoding: domain.EncodingIdentity,
		Length:   doc.Size,
		Body:     &decodedBody{dec: dec, sealed: sealed, blob: rc},
	}, nil
}

// load returns owner's document id and its decrypted view.
func (s *DocumentService) load(ctx context.Context, ownerID string, dek []byte, id string) (domain.Document, domain.DocumentView, error) {
	if !domain.ValidID(id) {
		return domain.Document{}, domain.DocumentView{}, domain.ErrNotFound
	}
	doc, err := s.Docs.Get(ctx, ownerID, id)
	if err != nil {
		return domain.Document{}, domain.DocumentView{}, fmt.Errorf("get document: %w", err)
	}
	v, err := s.view(dek, doc)
	if err != nil {
		return domain.Document{}, domain.DocumentView{}, err
	}
	return doc, v, nil
}

// view decrypts d's metadata.
func (s *DocumentService) view(dek []byte, d domain.Document) (domain.DocumentView, error) {
	meta, err := s.Sealer.OpenMeta(dek, d.ID, d.SealedMeta)
	if err != nil {
		return domain.DocumentView{}, fmt.Errorf("open metadata of %s: %w", d.ID, err)
	}
	return newView(d, meta), nil
}

// checkQuota returns the user's stored bytes, or domain.ErrQuotaExceeded when they already
// reach the quota. Without a quota it does no I/O and returns 0.
func (s *DocumentService) checkQuota(ctx context.Context, ownerID string) (int64, error) {
	if s.Limits.QuotaBytes <= 0 {
		return 0, nil
	}
	u, err := s.Docs.Usage(ctx, ownerID)
	if err != nil {
		return 0, fmt.Errorf("usage: %w", err)
	}
	if u.StoredBytes >= s.Limits.QuotaBytes {
		return 0, fmt.Errorf("%w: %d of %d bytes stored", domain.ErrQuotaExceeded, u.StoredBytes, s.Limits.QuotaBytes)
	}
	return u.StoredBytes, nil
}

// checkFree fails with domain.ErrInsufficientStorage when writing need more bytes would leave
// less than Limits.MinFreeBytes free.
func (s *DocumentService) checkFree(need uint64) error {
	free, err := s.Blobs.FreeBytes()
	if err != nil {
		return fmt.Errorf("check free space: %w", err)
	}
	if free < s.Limits.MinFreeBytes || free-s.Limits.MinFreeBytes < need {
		return fmt.Errorf("%w: %d bytes free", domain.ErrInsufficientStorage, free)
	}
	return nil
}

func newView(d domain.Document, m domain.DocumentMeta) domain.DocumentView {
	return domain.DocumentView{
		ID:             d.ID,
		Name:           m.Name,
		MimeType:       m.MimeType,
		SHA256:         m.SHA256,
		Size:           d.Size,
		CompressedSize: d.CompressedSize,
		StoredSize:     d.StoredSize,
		CreatedAt:      d.CreatedAt,
	}
}

// normalizeSHA256 lower-cases a hex SHA-256; "" stays "". Errors: domain.ErrInvalidInput.
func normalizeSHA256(s string) (string, error) {
	if s == "" {
		return "", nil
	}
	if len(s) != 2*sha256.Size {
		return "", fmt.Errorf("%w: sha256 must be 64 hex characters", domain.ErrInvalidInput)
	}
	if _, err := hex.DecodeString(s); err != nil {
		return "", fmt.Errorf("%w: sha256 must be 64 hex characters", domain.ErrInvalidInput)
	}
	return strings.ToLower(s), nil
}

func isControl(r rune) bool { return r < 0x20 || r == 0x7f }

// malformed reports a decoding failure: the body's own read error when there is one,
// otherwise domain.ErrInvalidInput.
func malformed(body *bodyReader, format string, err error) error {
	if berr := body.failure(); berr != nil {
		return berr
	}
	return fmt.Errorf("%w: malformed %s stream: %v", domain.ErrInvalidInput, format, err)
}

// pump copies src to dst like io.Copy, but reports read and write failures separately.
func pump(dst io.Writer, src io.Reader) (readErr, writeErr error) {
	buf := make([]byte, copyBufferSize)
	for {
		n, rerr := src.Read(buf)
		if n > 0 {
			if _, err := dst.Write(buf[:n]); err != nil {
				return nil, err
			}
		}
		if rerr == io.EOF {
			return nil, nil
		}
		if rerr != nil {
			return rerr, nil
		}
	}
}

// bodyReader reads an upload body, honouring ctx, counting bytes and remembering the first
// failure (other than io.EOF) so that it can be told apart from decoding errors.
type bodyReader struct {
	ctx context.Context
	r   io.Reader
	n   int64
	err error
}

func (b *bodyReader) Read(p []byte) (int, error) {
	if b.err != nil {
		return 0, b.err
	}
	if err := b.ctx.Err(); err != nil {
		b.err = err
		return 0, err
	}
	n, err := b.r.Read(p)
	b.n += int64(n)
	if err != nil && err != io.EOF {
		b.err = fmt.Errorf("read upload body: %w", err)
		return n, b.err
	}
	return n, err
}

func (b *bodyReader) failure() error { return b.err }

// originalMeter hashes and counts original bytes and enforces the size limits as they stream.
type originalMeter struct {
	h        hash.Hash
	n        int64
	declared int64 // -1 when unknown
	limit    int64 // 0 = unlimited
}

func (m *originalMeter) Write(p []byte) (int, error) {
	next := m.n + int64(len(p))
	if m.limit > 0 && next > m.limit {
		return 0, fmt.Errorf("%w: more than %d bytes", domain.ErrPayloadTooLarge, m.limit)
	}
	if m.declared >= 0 && next > m.declared {
		return 0, fmt.Errorf("%w: more than the declared %d bytes", domain.ErrPayloadTooLarge, m.declared)
	}
	m.h.Write(p)
	m.n = next
	return len(p), nil
}

// countingWriter counts the bytes written through it (the stored zstd stream).
type countingWriter struct {
	w io.Writer
	n int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

// blobSink is the end of the store pipeline: it enforces the quota on every write and free
// space every freeSpaceCheckInterval bytes, and keeps the first failure. It is safe for
// concurrent use because compressor and sealer implementations may write from goroutines.
type blobSink struct {
	w         BlobWriter
	svc       *DocumentService
	quotaLeft int64 // bytes this blob may take; < 0 = unlimited

	mu        sync.Mutex
	n         int64
	nextCheck int64
	err       error
}

func (b *blobSink) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.err != nil {
		return 0, b.err
	}
	next := b.n + int64(len(p))
	if b.quotaLeft >= 0 && next > b.quotaLeft {
		b.err = fmt.Errorf("%w: the document does not fit in the quota", domain.ErrQuotaExceeded)
		return 0, b.err
	}
	if next >= b.nextCheck {
		if err := b.svc.checkFree(uint64(len(p))); err != nil {
			b.err = err
			return 0, err
		}
		for b.nextCheck <= next {
			b.nextCheck += freeSpaceCheckInterval
		}
	}
	n, err := b.w.Write(p)
	b.n += int64(n)
	if err != nil {
		b.err = fmt.Errorf("write blob: %w", err)
		return n, b.err
	}
	return n, nil
}

func (b *blobSink) failure() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.err
}

// errRecorder remembers the first error its reader returned (other than io.EOF). It is safe
// for a decoder that reads from its own goroutine.
type errRecorder struct {
	r   io.Reader
	mu  sync.Mutex
	err error
}

func (e *errRecorder) Read(p []byte) (int, error) {
	n, err := e.r.Read(p)
	if err != nil && err != io.EOF {
		e.mu.Lock()
		if e.err == nil {
			e.err = err
		}
		e.mu.Unlock()
	}
	return n, err
}

func (e *errRecorder) failure() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.err
}

// zstdBody is the stored zstd stream of a document; Close releases the blob.
type zstdBody struct {
	r    io.Reader
	blob io.Closer
	once sync.Once
	err  error
}

func (z *zstdBody) Read(p []byte) (int, error) { return z.r.Read(p) }

func (z *zstdBody) Close() error {
	z.once.Do(func() { z.err = z.blob.Close() })
	return z.err
}

// decodedBody is a document's original bytes. A decoding failure is reported as the sealer's
// error when the sealed stream failed (domain.ErrCorrupt on tampering), otherwise as
// domain.ErrCorrupt. Close releases the decoder and the blob.
type decodedBody struct {
	dec    io.ReadCloser
	sealed *errRecorder
	blob   io.Closer
	once   sync.Once
	err    error
}

func (d *decodedBody) Read(p []byte) (int, error) {
	n, err := d.dec.Read(p)
	if err == nil || err == io.EOF {
		return n, err
	}
	if serr := d.sealed.failure(); serr != nil {
		return n, serr
	}
	if errors.Is(err, domain.ErrCorrupt) {
		return n, err
	}
	return n, fmt.Errorf("%w: %v", domain.ErrCorrupt, err)
}

func (d *decodedBody) Close() error {
	d.once.Do(func() {
		_ = d.dec.Close()
		d.err = d.blob.Close()
	})
	return d.err
}
