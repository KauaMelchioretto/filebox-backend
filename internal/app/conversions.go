package app

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"path"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/KauaMelchioretto/filebox-backend/internal/domain"
)

type ConversionRepository interface {
	Enqueue(context.Context, domain.Conversion) error
	Get(ctx context.Context, owner, id string) (domain.Conversion, error)
	Pending(context.Context) ([]domain.Conversion, error)
	Start(context.Context, domain.Conversion, time.Time) (bool, error)
	Fail(context.Context, domain.Conversion, string, time.Time) error
	Complete(ctx context.Context, doc domain.Document, defaultLimit int, quota int64, now time.Time, warnings []string) error
	Prune(context.Context, time.Time) error
}

type ConversionGrants interface {
	Grant(token string) func() (domain.Session, error)
}

type Converter interface {
	Supports(source string) bool
	Convert(ctx context.Context, source string, data []byte, sheet *int, dst io.Writer) ([]string, error)
	Sheets(ctx context.Context, data []byte) ([]Worksheet, error)
}

// Worksheet.Index counts all workbook tabs, including charts and hidden sheets.
// The engine omits the names of hidden worksheets.
type Worksheet struct {
	Index  int    `json:"index"`
	Name   string `json:"name"`
	Hidden bool   `json:"hidden,omitempty"`
}

func selectSheet(sheets []Worksheet, index *int) (Worksheet, int, error) {
	var chosen *Worksheet
	visible := 0
	for _, sh := range sheets {
		if !sh.Hidden {
			visible++
		}
		if index == nil && !sh.Hidden || index != nil && *index == sh.Index {
			chosen = &sh
		}
	}
	switch {
	case visible == 0:
		return Worksheet{}, 0, &ConversionFailedError{"no_visible_sheet", domain.ErrInvalidInput}
	case index == nil && visible > 1:
		return Worksheet{}, 0, &ConversionFailedError{"sheet_required", domain.ErrInvalidInput}
	case chosen == nil:
		return Worksheet{}, 0, &ConversionFailedError{"sheet_not_found", domain.ErrInvalidInput}
	case chosen.Hidden:
		return Worksheet{}, 0, &ConversionFailedError{"sheet_hidden", domain.ErrInvalidInput}
	}
	return *chosen, visible, nil
}

type conversionFormat struct {
	target, mime string
	maxInput     int64
}

var formats = map[string]conversionFormat{
	"xlsx": {"csv", "text/csv; charset=utf-8", 4 << 20},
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
	// directWait bounds how long a direct conversion waits for the engine.
	directWait = 20 * time.Second
	// maxDirectWaiting bounds direct requests holding a body in memory.
	maxDirectWaiting = 2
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
	// busy serializes engine runs between the worker and direct conversions.
	busy    chan struct{}
	direct  chan struct{}
	listing chan struct{} // like direct, for the worksheets of stored documents
	timeout time.Duration
	running atomic.Pointer[string] // job whose output may still appear on disk
	// OnDone, when set before Run, is called after each job.
	OnDone func()
}

// Writing reports whether the worker may still store or take back the blob id.
func (s *ConversionService) Writing(id string) bool {
	r := s.running.Load()
	return r != nil && *r == id
}

func NewConversionService(docs *DocumentService, jobs ConversionRepository, sessions ConversionGrants, engine Converter) *ConversionService {
	const capacity = 8
	return &ConversionService{
		docs: docs, jobs: jobs, sessions: sessions, engine: engine,
		queue:   make(chan conversionTask, capacity),
		slots:   make(chan struct{}, capacity),
		busy:    make(chan struct{}, 1),
		direct:  make(chan struct{}, maxDirectWaiting),
		listing: make(chan struct{}, maxDirectWaiting),
		timeout: time.Minute,
	}
}

func (s *ConversionService) format(doc domain.DocumentView) (string, conversionFormat, error) {
	source := strings.ToLower(strings.TrimPrefix(path.Ext(doc.Name), "."))
	if source == "jpg" {
		source = "jpeg"
	}
	f, ok := formats[source]
	if !ok {
		return "", f, domain.ErrUnsupportedConversion
	}
	if !s.engine.Supports(source) {
		return "", f, domain.ErrConverterNotConfigured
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
	if errors.Is(err, domain.ErrConverterNotConfigured) {
		return []string{}, err
	}
	if err != nil {
		return []string{}, nil
	}
	return []string{f.target}, nil
}

func (s *ConversionService) Create(ctx context.Context, sess domain.Session, token, id, target string, sheet *int) (domain.Conversion, error) {
	doc, err := s.docs.Get(ctx, sess, id)
	if err != nil {
		return domain.Conversion{}, err
	}
	if sheet != nil && (*sheet < 0 || !strings.EqualFold(path.Ext(doc.Name), ".xlsx")) {
		return domain.Conversion{}, domain.ErrInvalidInput
	}
	source, f, err := s.format(doc)
	if errors.Is(err, domain.ErrConverterNotConfigured) && target != f.target {
		return domain.Conversion{}, domain.ErrUnsupportedConversion
	}
	if err != nil {
		return domain.Conversion{}, err
	}
	if target != f.target {
		return domain.Conversion{}, domain.ErrUnsupportedConversion
	}
	if source == "xlsx" {
		sheets, err := s.listStored(ctx, sess, id)
		switch {
		case err == nil:
			chosen, _, err := selectSheet(sheets, sheet)
			if err != nil {
				return domain.Conversion{}, err
			}
			sheet = &chosen.Index
		case errors.Is(err, domain.ErrConversionQueueFull) && sheet != nil:
			// The engine is busy, which is what the queue is for: the worker checks the choice.
		default:
			return domain.Conversion{}, err
		}
	}
	// Reserve capacity before persisting. Only this producer can fill its slot.
	select {
	case s.slots <- struct{}{}:
	default:
		return domain.Conversion{}, domain.ErrConversionQueueFull
	}
	j := domain.Conversion{
		ID: domain.NewID(), OwnerID: sess.UserID, SourceID: id,
		Target: target, Sheet: sheet, Status: domain.Queued, CreatedAt: clockNow(s.docs.Clock),
	}
	if err := s.jobs.Enqueue(ctx, j); err != nil {
		<-s.slots
		return domain.Conversion{}, err
	}
	s.queue <- conversionTask{j, s.sessions.Grant(token)}
	if j.Sheet != nil {
		j.Sheet = new(*j.Sheet)
	}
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
	// Before Start: a job that the database shows as running is always announced here.
	s.running.Store(&j.ID)
	defer func() {
		s.running.Store(nil)
		if s.OnDone != nil {
			s.OnDone()
		}
	}()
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
	name := outputName(src.Document.Name, f.target)
	return source, UploadInput{Name: name, MimeType: f.mime, Size: -1}, data, nil
}

func outputName(name, target string) string {
	stem := []rune(strings.TrimSuffix(name, path.Ext(name)))
	return string(stem[:min(len(stem), 254-len(target))]) + "." + target
}

func (s *ConversionService) acquire(ctx context.Context) error {
	select {
	case s.busy <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// ConversionFormat is a supported pair. Available is false when the pair
// needs a converter that is not configured.
type ConversionFormat struct {
	Source, Target string
	MaxBytes       int64
	Available      bool
}

func (s *ConversionService) Formats() []ConversionFormat {
	out := make([]ConversionFormat, 0, len(formats))
	for source, f := range formats {
		out = append(out, ConversionFormat{source, f.target, f.maxInput, s.engine.Supports(source)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Source < out[j].Source })
	return out
}

// ConversionFailedError carries the same codes as a failed job.
type ConversionFailedError struct {
	Code string
	Err  error
}

func (e *ConversionFailedError) Error() string { return "conversion failed: " + e.Code }
func (e *ConversionFailedError) Unwrap() error { return e.Err }

type DirectConversion struct {
	Name, MimeType string
	Data           []byte
	Warnings       []string
}

// withEngine bounds both the number of bodies in memory and the wait for
// the single codec slot. Load the body before taking that slot.
func (s *ConversionService) withEngine(ctx context.Context, slots chan struct{}, load func() ([]byte, error), work func(context.Context, []byte) error) error {
	select {
	case slots <- struct{}{}:
		defer func() { <-slots }()
	default:
		return domain.ErrConversionQueueFull
	}
	data, err := load()
	defer clear(data)
	if err != nil {
		return err
	}
	if len(data) == 0 {
		return &ConversionFailedError{"invalid_file", domain.ErrInvalidInput}
	}
	wait, stop := context.WithTimeout(ctx, directWait)
	err = s.acquire(wait)
	stop()
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return domain.ErrConversionQueueFull
	}
	defer func() { <-s.busy }()
	run, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	err = work(run, data)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if run.Err() != nil {
		err = run.Err()
	}
	if err != nil {
		return &ConversionFailedError{conversionCode(err), err}
	}
	return nil
}

func (s *ConversionService) DocumentSheets(ctx context.Context, sess domain.Session, id string) ([]Worksheet, error) {
	// Ownership takes precedence even when the engine queue is full.
	doc, err := s.docs.Get(ctx, sess, id)
	if err != nil {
		return nil, err
	}
	if !strings.EqualFold(path.Ext(doc.Name), ".xlsx") {
		return nil, domain.ErrUnsupportedConversion
	}
	return s.listStored(ctx, sess, id)
}

func (s *ConversionService) listStored(ctx context.Context, sess domain.Session, id string) ([]Worksheet, error) {
	var sheets []Worksheet
	err := s.withEngine(ctx, s.listing, func() ([]byte, error) {
		src, err := s.docs.Open(ctx, sess, id, false)
		if err != nil {
			return nil, err
		}
		_, _, data, err := s.readSource(src, "csv")
		return data, err
	}, func(run context.Context, data []byte) error {
		var err error
		sheets, err = s.engine.Sheets(run, data)
		return err
	})
	return sheets, err
}

func directInput(body io.Reader, limit int64) func() ([]byte, error) {
	return func() ([]byte, error) {
		data, err := io.ReadAll(io.LimitReader(body, limit+1))
		if int64(len(data)) > limit {
			return data, domain.ErrPayloadTooLarge
		}
		return data, err
	}
}

func (s *ConversionService) FileSheets(ctx context.Context, name string, size int64, body io.Reader) ([]Worksheet, error) {
	if err := domain.ValidateFileName(name); err != nil {
		return nil, err
	}
	if !strings.EqualFold(path.Ext(name), ".xlsx") {
		return nil, domain.ErrUnsupportedConversion
	}
	_, f, err := s.format(domain.DocumentView{Name: name, Size: max(size, 0)})
	if err != nil {
		return nil, err
	}
	var sheets []Worksheet
	err = s.withEngine(ctx, s.direct, directInput(body, f.maxInput), func(run context.Context, data []byte) error {
		sheets, err = s.engine.Sheets(run, data)
		return err
	})
	return sheets, err
}

func (s *ConversionService) sheetOutput(ctx context.Context, data []byte, index *int, name string) (*int, string, error) {
	sheets, err := s.engine.Sheets(ctx, data)
	if err != nil {
		return nil, "", fmt.Errorf("list worksheets: %w", err)
	}
	chosen, count, err := selectSheet(sheets, index)
	if err != nil {
		return nil, "", err
	}
	if count > 1 {
		suffix := strings.Map(func(r rune) rune {
			if r < 32 || r == 127 || r == '/' || r == '\\' {
				return '_'
			}
			return r
		}, chosen.Name)
		stem := []rune(strings.TrimSuffix(name, ".csv"))
		label := []rune(suffix)
		const available = 255 - len(" - .csv")
		label = label[:min(len(label), available-1)]
		name = string(stem[:min(len(stem), available-len(label))]) + " - " + string(label) + ".csv"
	}
	return &chosen.Index, name, nil
}

// ConvertDirect returns an attachment without storing either file.
func (s *ConversionService) ConvertDirect(ctx context.Context, name, target string, size int64, body io.Reader, sheet *int) (DirectConversion, error) {
	if err := domain.ValidateFileName(name); err != nil {
		return DirectConversion{}, err
	}
	if sheet != nil && (*sheet < 0 || !strings.EqualFold(path.Ext(name), ".xlsx")) {
		return DirectConversion{}, domain.ErrInvalidInput
	}
	source, f, err := s.format(domain.DocumentView{Name: name, Size: max(size, 0)})
	if errors.Is(err, domain.ErrConverterNotConfigured) && target != f.target {
		return DirectConversion{}, domain.ErrUnsupportedConversion
	}
	if err != nil {
		return DirectConversion{}, err
	}
	if target != f.target {
		return DirectConversion{}, domain.ErrUnsupportedConversion
	}
	result := DirectConversion{Name: outputName(name, f.target), MimeType: f.mime}
	err = s.withEngine(ctx, s.direct, directInput(body, f.maxInput), func(run context.Context, data []byte) error {
		if source == "xlsx" {
			sheet, result.Name, err = s.sheetOutput(run, data, sheet, result.Name)
			if err != nil {
				return err
			}
		}
		var out bytes.Buffer
		dst := &conversionWriter{w: &out, left: maxConversionOutput}
		result.Warnings, err = s.engine.Convert(run, source, data, sheet, dst)
		if dst.err != nil {
			return dst.err
		}
		result.Data = out.Bytes()
		return err
	})
	if err != nil {
		clear(result.Data)
		return DirectConversion{}, err
	}
	return result, nil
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
	if err := s.acquire(ctx); err != nil {
		return err
	}
	defer func() { <-s.busy }()
	sheet := t.job.Sheet
	if source == "xlsx" {
		sheet, in.Name, err = s.sheetOutput(ctx, data, sheet, in.Name)
		if err != nil {
			return err
		}
	}
	// Publication follows EOF, which is sent only after warnings are ready.
	var warnings []string
	publish := func(ctx context.Context, d domain.Document) error {
		current, err := s.authorize(t)
		if err != nil {
			return err
		}
		clear(current.DEK)
		limits := s.docs.Limits
		return s.jobs.Complete(ctx, d, limits.DefaultMaxDocuments, limits.QuotaBytes, clockNow(s.docs.Clock), warnings)
	}

	// The upload only sees EOF after the converter exits successfully, even if
	// a failed encoder already produced bytes. Stop both sides on early return.
	pr, pw := io.Pipe()
	run, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		dst := &conversionWriter{w: pw, left: maxConversionOutput}
		var err error
		warnings, err = s.engine.Convert(run, source, data, sheet, dst)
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
	var failed *ConversionFailedError
	if errors.As(err, &failed) {
		return failed.Code
	}
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.Is(err, domain.ErrUnauthorized), errors.Is(err, domain.ErrAccountInactive):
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
	case errors.Is(err, domain.ErrConverterUnavailable), errors.Is(err, domain.ErrConverterNotConfigured):
		return "converter_unavailable"
	default:
		return "conversion_failed"
	}
}
