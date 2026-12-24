package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/KauaMelchioretto/filebox-backend/internal/domain"
)

type sheetEngine struct {
	sheets []Worksheet
	calls  int
}

func (*sheetEngine) Supports(string) bool { return true }
func (e *sheetEngine) Sheets(context.Context, []byte) ([]Worksheet, error) {
	e.calls++
	return e.sheets, nil
}
func (e *sheetEngine) Convert(_ context.Context, _ string, _ []byte, sheet *int, w io.Writer) ([]string, error) {
	if sheet == nil || *sheet != 2 {
		return nil, domain.ErrInvalidInput
	}
	_, err := io.WriteString(w, "data\r\n")
	return []string{"formatting_lost"}, err
}

type inactivePublication struct {
	testConversions
	attempts int
}

func (r *inactivePublication) Complete(context.Context, domain.Document, int, int64, time.Time, []string) error {
	r.attempts++
	return fmt.Errorf("publish: %w", domain.ErrAccountInactive)
}

func TestSheetRecheckedAndInactivePublication(t *testing.T) {
	for _, code := range []string{"sheet_hidden", "authorization_expired"} {
		t.Run(code, func(t *testing.T) {
			ctx := t.Context()
			e := newDocEnv(Limits{})
			doc := e.upload(t, aliceSession, "book.xlsx", []byte("test"))
			jobs := &inactivePublication{}
			engine := &sheetEngine{sheets: []Worksheet{{Index: 0, Hidden: true}, {Index: 2, Name: "data"}}}
			s := NewConversionService(e.svc, jobs, &testGrant{}, engine)
			j, err := s.Create(ctx, aliceSession, "token", doc.ID, "csv", nil)
			if err != nil || j.Sheet == nil || *j.Sheet != 2 {
				t.Fatal(j, err)
			}
			*j.Sheet = 3
			attempts := 1
			if code == "sheet_hidden" {
				engine.sheets = []Worksheet{{Index: 0, Name: "now visible"}, {Index: 2, Hidden: true}}
				attempts = 0
			}
			if err := s.process(ctx, <-s.queue); err != nil {
				t.Fatal(err)
			}
			if engine.calls != 2 || jobs.attempts != attempts || jobs.job.ErrorCode != code || jobs.job.Status != domain.Failed {
				t.Fatal(engine.calls, jobs.attempts, jobs.job)
			}
			if committed, _, open := e.blobs.snapshot(); committed != 1 || open != 0 || e.docs.count() != 1 {
				t.Fatal(committed, open)
			}
		})
	}
}

func TestSheetWaitLimitsAndName(t *testing.T) {
	e := newDocEnv(Limits{})
	ctx := t.Context()
	engine := &sheetEngine{sheets: []Worksheet{{Index: 0, Name: "other"}, {Index: 2, Name: "data/\\\x7f\n"}}}
	s := NewConversionService(e.svc, &testConversions{}, &testGrant{}, engine)
	doc := e.upload(t, aliceSession, "book.xlsx", []byte("test"))
	for range cap(s.direct) {
		s.direct <- struct{}{}
	}
	if _, err := s.FileSheets(ctx, "x.xlsx", 1, strings.NewReader("x")); !errors.Is(err, domain.ErrConversionQueueFull) {
		t.Fatal(err)
	}
	// Slow uploads to the direct conversion do not keep stored documents out of the queue.
	if _, err := s.Create(ctx, aliceSession, "token", doc.ID, "csv", new(2)); err != nil || engine.calls != 1 {
		t.Fatal(err, engine.calls)
	}
	// With the engine out of reach an explicit choice still queues, and the worker checks it.
	// Without one there is nothing to queue yet.
	for range cap(s.listing) {
		s.listing <- struct{}{}
	}
	if j, err := s.Create(ctx, aliceSession, "token", doc.ID, "csv", new(9)); err != nil || *j.Sheet != 9 {
		t.Fatal(j, err)
	}
	if _, err := s.Create(ctx, aliceSession, "token", doc.ID, "csv", nil); !errors.Is(err, domain.ErrConversionQueueFull) {
		t.Fatal(err)
	}
	if engine.calls != 1 || len(s.queue) != 2 {
		t.Fatal(engine.calls, len(s.queue))
	}
	<-s.direct
	if _, err := s.FileSheets(ctx, "x.xlsx", 4<<20+1, strings.NewReader("")); !errors.Is(err, domain.ErrPayloadTooLarge) {
		t.Fatal(err)
	}
	if _, err := s.FileSheets(ctx, "x.xlsx", -1, strings.NewReader(strings.Repeat("x", 4<<20+1))); !errors.Is(err, domain.ErrPayloadTooLarge) {
		t.Fatal(err)
	}
	got, err := s.ConvertDirect(ctx, strings.Repeat("á", 250)+".xlsx", "csv", 1, strings.NewReader("x"), new(2))
	if err != nil || domain.ValidateFileName(got.Name) != nil || !strings.HasSuffix(got.Name, " - data____.csv") || got.MimeType != "text/csv; charset=utf-8" {
		t.Fatal(got, err)
	}
}
