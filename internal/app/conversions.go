package app

import (
	"context"
	"errors"
	"io"
	"path"
	"strings"
	"time"

	"github.com/KauaMelchioretto/filebox-backend/internal/domain"
)

type ConversionRepository interface {
	Enqueue(context.Context, domain.Conversion) error
	Get(ctx context.Context, owner, id string) (domain.Conversion, error)
	Pending(context.Context) ([]domain.Conversion, error)
	Start(context.Context, domain.Conversion, time.Time) (bool, error)
	Fail(context.Context, domain.Conversion, string, time.Time) error
	Complete(ctx context.Context, doc domain.Document, defaultLimit int, quota int64, now time.Time) error
	Prune(context.Context, time.Time) error
}

type ConversionGrants interface {
	Grant(token string) func() (domain.Session, error)
}

type Converter interface {
	Supports(source string) bool
	Convert(ctx context.Context, source string, data []byte, dst io.Writer) error
}

type conversionFormat struct {
	target, mime string
	maxInput     int64
}

var formats = map[string]conversionFormat{
	"jpeg": {"png", "image/png", 6 << 20},
	"png":  {"jpeg", "image/jpeg", 6 << 20},
	"csv":  {"xlsx", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", 2 << 20},
	"docx": {"pdf", "application/pdf", 4 << 20},
	"txt":  {"md", "text/markdown; charset=utf-8", 2 << 20},
	"md":   {"html", "text/html; charset=utf-8", 256 << 10},
	"html": {"md", "text/markdown; charset=utf-8", 256 << 10},
}

const (
	conversionTTL       = 2 * time.Minute
	maxConversionOutput = 16 << 20
)

type conversionTask struct {
	job     domain.Conversion
	session func() (domain.Session, error)
}

type ConversionService struct {
	docs     *DocumentService
	jobs     ConversionRepository
	sessions ConversionGrants
	engine   Converter
	queue    chan conversionTask
	slots    chan struct{}
	timeout  time.Duration
}

func NewConversionService(docs *DocumentService, jobs ConversionRepository, sessions ConversionGrants, engine Converter) *ConversionService {
	const capacity = 8
	return &ConversionService{
		docs: docs, jobs: jobs, sessions: sessions, engine: engine,
		queue:   make(chan conversionTask, capacity),
		slots:   make(chan struct{}, capacity),
		timeout: time.Minute,
	}
}

func (s *ConversionService) format(doc domain.DocumentView) (string, conversionFormat, error) {
	source := strings.ToLower(strings.TrimPrefix(path.Ext(doc.Name), "."))
	if source == "jpg" {
		source = "jpeg"
	}
	f, ok := formats[source]
	if !ok || !s.engine.Supports(source) {
		return "", f, domain.ErrUnsupportedConversion
	}
	if doc.Size < 0 || doc.Size > f.maxInput {
		return "", f, domain.ErrPayloadTooLarge
	}
	return source, f, nil
}

func (s *ConversionService) Targets(ctx context.Context, sess domain.Session, id string) ([]string, error) {
	doc, err := s.docs.Get(ctx, sess, id)
	if err != nil {
		return nil, err
	}
	_, f, err := s.format(doc)
	if err != nil {
		return []string{}, nil
	}
	return []string{f.target}, nil
}

func (s *ConversionService) Create(ctx context.Context, sess domain.Session, token, id, target string) (domain.Conversion, error) {
	doc, err := s.docs.Get(ctx, sess, id)
	if err != nil {
		return domain.Conversion{}, err
	}
	_, f, err := s.format(doc)
	if err != nil {
		return domain.Conversion{}, err
	}
	if target != f.target {
		return domain.Conversion{}, domain.ErrUnsupportedConversion
	}
	// Reserve capacity before persisting. Only this producer can fill its slot.
	select {
	case s.slots <- struct{}{}:
	default:
		return domain.Conversion{}, domain.ErrConversionQueueFull
	}
	j := domain.Conversion{
		ID: domain.NewID(), OwnerID: sess.UserID, SourceID: id,
		Target: target, Status: domain.Queued, CreatedAt: clockNow(s.docs.Clock),
	}
	if err := s.jobs.Enqueue(ctx, j); err != nil {
		<-s.slots
		return domain.Conversion{}, err
	}
	s.queue <- conversionTask{j, s.sessions.Grant(token)}
	return j, nil
}

func (s *ConversionService) Get(ctx context.Context, sess domain.Session, id string) (domain.Conversion, error) {
	return s.jobs.Get(ctx, sess.UserID, id)
}

// Recover runs once before accepting requests. A crash between blob rename and
// the SQL commit can leave an unreferenced output, never a published document.
func (s *ConversionService) Recover(ctx context.Context) error {
	jobs, err := s.jobs.Pending(ctx)
	if err != nil {
		return err
	}
	for _, j := range jobs {
		if j.Status == domain.Running {
			if err := s.docs.Blobs.Delete(ctx, j.ID); err != nil {
				return err
			}
		}
		if err := s.jobs.Fail(ctx, j, "authorization_expired", clockNow(s.docs.Clock)); err != nil {
			return err
		}
	}
	return nil
}

// Run owns the single worker. A database failure is fatal so the supervisor
// can restart and reconcile pending jobs instead of losing a delivery.
func (s *ConversionService) Run(ctx context.Context) error {
	sweep := time.NewTicker(time.Hour)
	defer sweep.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-sweep.C:
			if err := s.jobs.Prune(ctx, clockNow(s.docs.Clock).Add(-24*time.Hour)); err != nil {
				return err
			}
		case task := <-s.queue:
			err := s.process(ctx, task)
			<-s.slots
			if err != nil {
				return err
			}
		}
	}
}

func (s *ConversionService) process(parent context.Context, task conversionTask) error {
	j := task.job
	claimed, err := s.jobs.Start(parent, j, clockNow(s.docs.Clock))
	if err != nil || !claimed {
		return err
	}
	ctx, cancel := context.WithTimeout(parent, s.timeout)
	defer cancel()
	err = s.convert(ctx, task)
	if err == nil {
		return nil
	}
	if ctx.Err() != nil {
		err = ctx.Err()
	}
	return s.jobs.Fail(parent, j, conversionCode(err), clockNow(s.docs.Clock))
}

func (s *ConversionService) authorize(t conversionTask) (domain.Session, error) {
	if !clockNow(s.docs.Clock).Before(t.job.CreatedAt.Add(conversionTTL)) {
		return domain.Session{}, domain.ErrUnauthorized
	}
	sess, err := t.session()
	if err != nil || sess.UserID != t.job.OwnerID {
		clear(sess.DEK)
		return domain.Session{}, domain.ErrUnauthorized
	}
	return sess, nil
}

// readSource releases the decoder and file before starting the output encoder.
// Check the size against the format limit before allocating, then verify EOF.
func (s *ConversionService) readSource(src Content, target string) (string, UploadInput, []byte, error) {
	defer src.Body.Close()
	source, f, err := s.format(src.Document)
	if err != nil {
		return "", UploadInput{}, nil, err
	}
	if f.target != target {
		return "", UploadInput{}, nil, domain.ErrUnsupportedConversion
	}
	data := make([]byte, src.Document.Size)
	if _, err := io.ReadFull(src.Body, data); err != nil {
		return "", UploadInput{}, nil, domain.ErrCorrupt
	}
	if n, err := src.Body.Read(make([]byte, 1)); n != 0 || err != io.EOF {
		return "", UploadInput{}, nil, domain.ErrCorrupt
	}
	name := strings.TrimSuffix(src.Document.Name, path.Ext(src.Document.Name))
	stem := []rune(name)
	name = string(stem[:min(len(stem), 254-len(f.target))]) + "." + f.target
	return source, UploadInput{Name: name, MimeType: f.mime, Size: -1}, data, nil
}

func (s *ConversionService) convert(ctx context.Context, t conversionTask) error {
	sess, err := s.authorize(t)
	if err != nil {
		return err
	}
	defer clear(sess.DEK)
	src, err := s.docs.Open(ctx, sess, t.job.SourceID, false)
	if err != nil {
		return err
	}
	source, in, data, err := s.readSource(src, t.job.Target)
	if err != nil {
		return err
	}
	defer clear(data)
	if err := ctx.Err(); err != nil {
		return err
	}
	publish := func(ctx context.Context, d domain.Document) error {
		current, err := s.authorize(t)
		if err != nil {
			return err
		}
		clear(current.DEK)
		limits := s.docs.Limits
		return s.jobs.Complete(ctx, d, limits.DefaultMaxDocuments, limits.QuotaBytes, clockNow(s.docs.Clock))
	}

	// The upload only sees EOF after the converter exits successfully, even if
	// a failed encoder already produced bytes. Stop both sides on early return.
	pr, pw := io.Pipe()
	run, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		dst := &conversionWriter{w: pw, left: maxConversionOutput}
		err := s.engine.Convert(run, source, data, dst)
		if dst.err != nil {
			err = dst.err
		}
		pw.CloseWithError(err)
	}()
	_, err = s.docs.store(ctx, sess, in, pr, func() string { return "" }, t.job.ID, publish)
	cancel()
	pr.Close()
	<-done
	return err
}

type conversionWriter struct {
	w    io.Writer
	left int
	err  error
}

func (w *conversionWriter) Write(b []byte) (int, error) {
	if w.err != nil {
		return 0, w.err
	}
	if len(b) > w.left {
		w.err = domain.ErrPayloadTooLarge
		return 0, w.err
	}
	n, err := w.w.Write(b)
	w.left -= n
	w.err = err
	return n, err
}

func conversionCode(err error) string {
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.Is(err, domain.ErrUnauthorized):
		return "authorization_expired"
	case errors.Is(err, domain.ErrNotFound):
		return "source_not_found"
	case errors.Is(err, domain.ErrQuotaExceeded):
		return "quota_exceeded"
	case errors.Is(err, domain.ErrInsufficientStorage):
		return "insufficient_storage"
	case errors.Is(err, domain.ErrPayloadTooLarge):
		return "limit_exceeded"
	case errors.Is(err, domain.ErrInvalidInput), errors.Is(err, domain.ErrCorrupt):
		return "invalid_file"
	case errors.Is(err, domain.ErrConverterUnavailable):
		return "converter_unavailable"
	default:
		return "conversion_failed"
	}
}
