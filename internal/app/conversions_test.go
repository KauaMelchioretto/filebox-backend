package app

import (
	"bytes"
	"context"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/KauaMelchioretto/filebox-backend/internal/domain"
)

type testConversions struct {
	ConversionRepository
	job domain.Conversion
}

func (r *testConversions) Enqueue(_ context.Context, j domain.Conversion) error {
	r.job = j
	return nil
}
func (r *testConversions) Start(context.Context, domain.Conversion, time.Time) (bool, error) {
	r.job.Status = domain.Running
	return true, nil
}
func (r *testConversions) Fail(_ context.Context, _ domain.Conversion, code string, _ time.Time) error {
	r.job.Status = domain.Failed
	r.job.ErrorCode = code
	return nil
}
func (r *testConversions) Pending(context.Context) ([]domain.Conversion, error) {
	return []domain.Conversion{r.job}, nil
}

type testGrant struct{ revoked bool }

func (g *testGrant) Grant(string) func() (domain.Session, error) {
	return func() (domain.Session, error) {
		if g.revoked {
			return domain.Session{}, domain.ErrUnauthorized
		}
		s := aliceSession
		s.DEK = bytes.Clone(s.DEK)
		return s, nil
	}
}

type testEngine func(context.Context, io.Writer) error

func (testEngine) Supports(string) bool { return true }
func (f testEngine) Convert(ctx context.Context, _ string, _ []byte, _ *int, w io.Writer) ([]string, error) {
	return nil, f(ctx, w)
}
func (testEngine) Sheets(context.Context, []byte) ([]Worksheet, error) {
	panic("unexpected listing")
}

func TestFailedConversionNeverPublishes(t *testing.T) {
	for _, code := range []string{"authorization_expired", "timeout", "invalid_file", "limit_exceeded", "source_not_found", "quota_exceeded", "revoked"} {
		t.Run(code, func(t *testing.T) {
			e := newDocEnv(Limits{})
			doc := e.upload(t, aliceSession, "test.txt", []byte("hello"))
			jobs := &testConversions{}
			grant := &testGrant{}
			engine := testEngine(func(ctx context.Context, w io.Writer) error {
				if code == "timeout" {
					<-ctx.Done()
					return ctx.Err()
				}
				if _, err := io.WriteString(w, "partial"); err != nil {
					return err
				}
				switch code {
				case "invalid_file":
					return domain.ErrInvalidInput
				case "revoked":
					grant.revoked = true
				case "limit_exceeded":
					_, err := w.Write(make([]byte, maxConversionOutput))
					return err
				}
				return nil
			})
			s := NewConversionService(e.svc, jobs, grant, engine)
			_, err := s.Create(t.Context(), aliceSession, "token", doc.ID, "md", nil)
			wantErr(t, err, nil)
			expected := code
			switch code {
			case "timeout":
				s.timeout = time.Millisecond
			case "authorization_expired":
				e.clock.Advance(conversionTTL)
			case "revoked":
				expected = "authorization_expired"
			case "quota_exceeded":
				e.svc.Limits.QuotaBytes = 1
			case "source_not_found":
				wantErr(t, e.svc.Delete(t.Context(), aliceSession, doc.ID), nil)
			}
			wantErr(t, s.process(t.Context(), <-s.queue), nil)
			if jobs.job.Status != domain.Failed || jobs.job.ErrorCode != expected {
				t.Fatalf("job: %+v", jobs.job)
			}
			n := 1
			if code == "source_not_found" {
				n = 0
			}
			if committed, _, open := e.blobs.snapshot(); committed != n || open != 0 || e.docs.count() != n {
				t.Fatalf("committed=%d open=%d documents=%d", committed, open, e.docs.count())
			}
		})
	}
}

func TestConversionQueueAndCrashRecovery(t *testing.T) {
	e := newDocEnv(Limits{})
	doc := e.upload(t, aliceSession, "test.txt", []byte("hello"))
	jobs := &testConversions{}
	s := NewConversionService(e.svc, jobs, &testGrant{}, testEngine(nil))
	for range cap(s.queue) {
		_, err := s.Create(t.Context(), aliceSession, "token", doc.ID, "md", nil)
		wantErr(t, err, nil)
	}
	if _, err := s.Create(t.Context(), aliceSession, "token", doc.ID, "md", nil); !errors.Is(err, domain.ErrConversionQueueFull) {
		t.Fatal(err)
	}
	jobs.job.Status = domain.Running
	e.blobs.setBlob(jobs.job.ID, []byte("orphan"))
	wantErr(t, s.Recover(t.Context()), nil)
	if jobs.job.ErrorCode != "authorization_expired" || e.blobs.blob(jobs.job.ID) != nil || e.blobs.blob(doc.ID) == nil {
		t.Fatal("incorrect recovery")
	}
}
