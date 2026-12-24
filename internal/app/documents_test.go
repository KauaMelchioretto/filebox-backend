package app

import (
	"bytes"
	"context"
	"errors"
	"io"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/KauaMelchioretto/filebox-backend/internal/domain"
)

func TestUploadRoundTrip(t *testing.T) {
	text := textData(300 << 10)
	random := randomData(200<<10, 1)
	textZstd := zstdOf(t, text)

	cases := []struct {
		name string
		in   UploadInput
		body []byte
		orig []byte
	}{
		{name: "identity", in: UploadInput{Name: "a.txt", MimeType: "text/plain", Encoding: domain.EncodingIdentity, Size: -1}, body: text, orig: text},
		{name: "default encoding and mime", in: UploadInput{Name: "a.bin", Size: -1}, body: random, orig: random},
		{name: "gzip", in: UploadInput{Name: "a.txt", Encoding: domain.EncodingGzip, Size: int64(len(text)), SHA256: hexSHA(text)}, body: gzipOf(t, text), orig: text},
		{name: "zstd passthrough", in: UploadInput{Name: "a.txt", Encoding: domain.EncodingZstd, Size: int64(len(text)), SHA256: strings.ToUpper(hexSHA(text))}, body: textZstd, orig: text},
		{name: "empty identity", in: UploadInput{Name: "empty", Size: 0}, body: nil, orig: []byte{}},
		{name: "empty zstd", in: UploadInput{Name: "empty", Encoding: domain.EncodingZstd, Size: -1}, body: nil, orig: []byte{}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			e := newDocEnv(Limits{MaxUploadBytes: 1 << 30, QuotaBytes: 1 << 30, MinFreeBytes: 1 << 20})
			v, err := e.svc.Upload(ctx, aliceSession, tc.in, bytes.NewReader(tc.body))
			wantErr(t, err, nil)

			wantMime := tc.in.MimeType
			if wantMime == "" {
				wantMime = "application/octet-stream"
			}
			if !domain.ValidID(v.ID) || v.Name != tc.in.Name || v.MimeType != wantMime || v.SHA256 != hexSHA(tc.orig) ||
				v.Size != int64(len(tc.orig)) || !v.CreatedAt.Equal(e.clock.Now()) {
				t.Fatalf("view = %+v", v)
			}
			blob := e.blobs.blob(v.ID)
			if int64(len(blob)) != v.StoredSize {
				t.Fatalf("StoredSize = %d, blob has %d bytes", v.StoredSize, len(blob))
			}
			if v.StoredSize != v.CompressedSize+sealHeaderLen {
				t.Fatalf("StoredSize %d, CompressedSize %d", v.StoredSize, v.CompressedSize)
			}

			// Stored zstd representation.
			c, err := e.svc.Open(ctx, aliceSession, v.ID, true)
			wantErr(t, err, nil)
			if c.Encoding != domain.EncodingZstd || c.Length != v.CompressedSize || c.Document != v {
				t.Fatalf("zstd content = %+v", c)
			}
			stored := readAll(t, c)
			if int64(len(stored)) != v.CompressedSize {
				t.Fatalf("stored zstd has %d bytes, CompressedSize %d", len(stored), v.CompressedSize)
			}
			if tc.in.Encoding == domain.EncodingZstd && len(tc.body) > 0 && !bytes.Equal(stored, tc.body) {
				t.Fatal("client zstd stream was not stored as is")
			}
			if got := unzstd(t, stored); !bytes.Equal(got, tc.orig) {
				t.Fatal("stored zstd does not decode to the original")
			}

			// Original representation.
			c, err = e.svc.Open(ctx, aliceSession, v.ID, false)
			wantErr(t, err, nil)
			if c.Encoding != domain.EncodingIdentity || c.Length != v.Size {
				t.Fatalf("identity content = %+v", c)
			}
			if got := readAll(t, c); !bytes.Equal(got, tc.orig) {
				t.Fatal("decoded content differs from the original")
			}
			if _, _, open := e.blobs.snapshot(); open != 0 {
				t.Fatalf("%d blob readers left open", open)
			}
		})
	}
}

func TestUploadErrors(t *testing.T) {
	text := textData(100 << 10)
	big := randomData(9<<20, 2)

	type tcase struct {
		name   string
		limits Limits
		in     UploadInput
		body   func(t *testing.T) io.Reader
		setup  func(e *docEnv)
		ctx    func() context.Context
		want   error
		// noBlob: the request is refused before a blob is created.
		noBlob bool
	}
	plain := func(b []byte) func(*testing.T) io.Reader {
		return func(*testing.T) io.Reader { return bytes.NewReader(b) }
	}
	zstdBody := func(b []byte) func(*testing.T) io.Reader {
		return func(t *testing.T) io.Reader { return bytes.NewReader(zstdOf(t, b)) }
	}
	gzipBody := func(b []byte) func(*testing.T) io.Reader {
		return func(t *testing.T) io.Reader { return bytes.NewReader(gzipOf(t, b)) }
	}
	cancelled := func() context.Context {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		return ctx
	}
	id := UploadInput{Name: "a.txt", Size: -1}
	withEnc := func(enc domain.Encoding) UploadInput { in := id; in.Encoding = enc; return in }
	withSize := func(in UploadInput, n int64) UploadInput { in.Size = n; return in }
	withSHA := func(in UploadInput, s string) UploadInput { in.SHA256 = s; return in }
	truncated := func(t *testing.T) io.Reader {
		z := zstdOf(t, randomData(64<<10, 3))
		return bytes.NewReader(z[:len(z)/2])
	}
	trailing := func(t *testing.T) io.Reader {
		return bytes.NewReader(append(zstdOf(t, text), "garbage!"...))
	}

	cases := []tcase{
		{name: "empty name", in: UploadInput{Size: -1}, body: plain(text), want: domain.ErrInvalidInput, noBlob: true},
		{name: "name with slash", in: UploadInput{Name: "a/b", Size: -1}, body: plain(text), want: domain.ErrInvalidInput, noBlob: true},
		{name: "unsupported encoding", in: withEnc("br"), body: plain(text), want: domain.ErrUnsupportedEncoding, noBlob: true},
		{name: "malformed sha", in: withSHA(id, "abc"), body: plain(text), want: domain.ErrInvalidInput, noBlob: true},
		{name: "non-hex sha", in: withSHA(id, strings.Repeat("z", 64)), body: plain(text), want: domain.ErrInvalidInput, noBlob: true},
		{name: "negative size", in: withSize(id, -2), body: plain(text), want: domain.ErrInvalidInput, noBlob: true},
		{name: "bad mime", in: UploadInput{Name: "a", MimeType: "text/\x01", Size: -1}, body: plain(text), want: domain.ErrInvalidInput, noBlob: true},
		{name: "declared size over limit", limits: Limits{MaxUploadBytes: 10}, in: withSize(id, 11), body: plain(text), want: domain.ErrPayloadTooLarge, noBlob: true},
		{name: "identity over limit", limits: Limits{MaxUploadBytes: 1000}, in: id, body: plain(text), want: domain.ErrPayloadTooLarge},
		{name: "gzip over limit", limits: Limits{MaxUploadBytes: 1000}, in: withEnc(domain.EncodingGzip), body: gzipBody(text), want: domain.ErrPayloadTooLarge},
		{name: "zstd over limit", limits: Limits{MaxUploadBytes: 1000}, in: withEnc(domain.EncodingZstd), body: zstdBody(text), want: domain.ErrPayloadTooLarge},
		{name: "identity over declared size", in: withSize(id, 10), body: plain(text), want: domain.ErrPayloadTooLarge},
		{name: "zstd over declared size", in: withSize(withEnc(domain.EncodingZstd), 10), body: zstdBody(text), want: domain.ErrPayloadTooLarge},
		{name: "under declared size", in: withSize(id, int64(len(text))+1), body: plain(text), want: domain.ErrInvalidInput},
		{name: "sha mismatch", in: withSHA(id, hexSHA([]byte("other"))), body: plain(text), want: domain.ErrChecksumMismatch},
		{name: "zstd sha mismatch", in: withSHA(withEnc(domain.EncodingZstd), hexSHA([]byte("other"))), body: zstdBody(text), want: domain.ErrChecksumMismatch},
		{name: "invalid gzip header", in: withEnc(domain.EncodingGzip), body: plain(text), want: domain.ErrInvalidInput, noBlob: false},
		{name: "corrupt gzip body", in: withEnc(domain.EncodingGzip), body: func(t *testing.T) io.Reader {
			g := gzipOf(t, text)
			g[len(g)-5] ^= 0xff // breaks the CRC
			return bytes.NewReader(g)
		}, want: domain.ErrInvalidInput},
		{name: "invalid zstd", in: withEnc(domain.EncodingZstd), body: plain(text), want: domain.ErrInvalidInput},
		{name: "truncated zstd", in: withEnc(domain.EncodingZstd), body: truncated, want: domain.ErrInvalidInput},
		{name: "zstd trailing garbage", in: withEnc(domain.EncodingZstd), body: trailing, want: domain.ErrInvalidInput},
		{name: "zstd window over limit", in: withEnc(domain.EncodingZstd), body: zstdBody(big), setup: func(e *docEnv) { e.comp.maxWindow = 1 << 10 }, want: domain.ErrInvalidInput},
		{name: "no free space at start", limits: Limits{MinFreeBytes: 100}, in: id, body: plain(text), setup: func(e *docEnv) { e.blobs.free = 99 }, want: domain.ErrInsufficientStorage, noBlob: true},
		{name: "free space runs out mid-way", limits: Limits{MinFreeBytes: 1 << 20}, in: id, body: plain(big), setup: func(e *docEnv) { e.blobs.freeSeq = []uint64{1 << 30, 1 << 20} }, want: domain.ErrInsufficientStorage},
		{name: "free space runs out mid-way, zstd", limits: Limits{MinFreeBytes: 1 << 20}, in: withEnc(domain.EncodingZstd), body: zstdBody(big), setup: func(e *docEnv) { e.blobs.freeSeq = []uint64{1 << 30, 1 << 20} }, want: domain.ErrInsufficientStorage},
		{name: "free space check fails", in: id, body: plain(text), setup: func(e *docEnv) { e.blobs.freeErr = errBoom }, want: errBoom, noBlob: true},
		{name: "quota already used", limits: Limits{QuotaBytes: 100}, in: id, body: plain(text), setup: func(e *docEnv) {
			e.docs.m["x"] = domain.Document{ID: "x", OwnerID: aliceSession.UserID, StoredSize: 100}
		}, want: domain.ErrQuotaExceeded, noBlob: true},
		{name: "quota exceeded while writing", limits: Limits{QuotaBytes: 64 << 10}, in: id, body: plain(randomData(256<<10, 4)), want: domain.ErrQuotaExceeded},
		{name: "quota exceeded while writing zstd", limits: Limits{QuotaBytes: 64 << 10}, in: withEnc(domain.EncodingZstd), body: zstdBody(randomData(256<<10, 4)), want: domain.ErrQuotaExceeded},
		{name: "usage fails", limits: Limits{QuotaBytes: 100}, in: id, body: plain(text), setup: func(e *docEnv) { e.docs.usageErr = errBoom }, want: errBoom, noBlob: true},
		{name: "blob create fails", in: id, body: plain(text), setup: func(e *docEnv) { e.blobs.createErr = errBoom }, want: errBoom, noBlob: true},
		{name: "seal writer fails", in: id, body: plain(text), setup: func(e *docEnv) { e.sealer.sealErr = errBoom }, want: errBoom},
		{name: "seal close fails", in: id, body: plain(text), setup: func(e *docEnv) { e.sealer.closeErr = errBoom }, want: errBoom},
		{name: "blob write fails", in: id, body: plain(text), setup: func(e *docEnv) { e.blobs.writeErr = errBoom }, want: errBoom},
		{name: "blob write fails, zstd", in: withEnc(domain.EncodingZstd), body: zstdBody(text), setup: func(e *docEnv) { e.blobs.writeErr = errBoom }, want: errBoom},
		{name: "zstd writer fails", in: id, body: plain(text), setup: func(e *docEnv) { e.comp.writerErr = errBoom }, want: errBoom},
		{name: "zstd reader fails", in: withEnc(domain.EncodingZstd), body: zstdBody(text), setup: func(e *docEnv) { e.comp.readerErr = errBoom }, want: domain.ErrInvalidInput},
		{name: "seal meta fails", in: id, body: plain(text), setup: func(e *docEnv) { e.sealer.sealMetaErr = errBoom }, want: errBoom},
		{name: "commit fails", in: id, body: plain(text), setup: func(e *docEnv) { e.blobs.commitErr = errBoom }, want: errBoom},
		{name: "body read fails", in: id, body: func(*testing.T) io.Reader { return &errReader{data: text, err: errBoom} }, want: errBoom},
		{name: "gzip body read fails", in: withEnc(domain.EncodingGzip), body: func(t *testing.T) io.Reader {
			g := gzipOf(t, text)
			return &errReader{data: g[:len(g)/2], err: errBoom}
		}, want: errBoom},
		{name: "zstd body read fails", in: withEnc(domain.EncodingZstd), body: func(t *testing.T) io.Reader {
			z := zstdOf(t, randomData(256<<10, 5))
			return &errReader{data: z[:len(z)/2], err: errBoom}
		}, want: errBoom},
		{name: "context cancelled", in: id, body: plain(text), ctx: cancelled, want: context.Canceled},
		{name: "context cancelled, zstd", in: withEnc(domain.EncodingZstd), body: zstdBody(text), ctx: cancelled, want: context.Canceled},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newDocEnv(tc.limits)
			if tc.setup != nil {
				tc.setup(e)
			}
			ctx := context.Background()
			if tc.ctx != nil {
				ctx = tc.ctx()
			}
			before := e.docs.count()
			_, err := e.svc.Upload(ctx, aliceSession, tc.in, tc.body(t))
			wantErr(t, err, tc.want)

			committed, aborted, _ := e.blobs.snapshot()
			if committed != 0 {
				t.Fatalf("%d blobs committed after a failed upload", committed)
			}
			if tc.noBlob {
				if e.blobs.created != 0 {
					t.Fatal("a blob was created for a refused upload")
				}
			} else if e.blobs.created == 1 && aborted != 1 {
				t.Fatalf("blob not aborted (aborted=%d)", aborted)
			}
			if e.docs.count() != before {
				t.Fatal("a document row was created")
			}
		})
	}
}

func TestUploadChecksFreeSpacePeriodically(t *testing.T) {
	e := newDocEnv(Limits{MinFreeBytes: 1})
	data := randomData(17<<20, 6)
	_, err := e.svc.Upload(context.Background(), aliceSession, UploadInput{Name: "big", Size: -1}, bytes.NewReader(data))
	wantErr(t, err, nil)
	// One check before the upload and one per 8 MiB written (~17 MiB stored).
	if e.blobs.freeCalls != 3 {
		t.Fatalf("FreeBytes called %d times, want 3", e.blobs.freeCalls)
	}
}

func TestUploadRepositoryFailureDeletesBlob(t *testing.T) {
	for _, deleteErr := range []error{nil, errors.New("delete failed")} {
		e := newDocEnv(Limits{})
		e.docs.createErr = errBoom
		e.blobs.deleteErr = deleteErr
		_, err := e.svc.Upload(context.Background(), aliceSession, UploadInput{Name: "a", Size: -1}, strings.NewReader("hello"))
		wantErr(t, err, errBoom)
		if deleteErr != nil {
			wantErr(t, err, deleteErr)
			continue
		}
		if committed, _, _ := e.blobs.snapshot(); committed != 0 {
			t.Fatal("blob of a failed document was not deleted")
		}
	}
}

func TestUploadQuotaAccountsForExistingDocuments(t *testing.T) {
	e := newDocEnv(Limits{QuotaBytes: 1000})
	e.docs.m["x"] = domain.Document{ID: "x", OwnerID: aliceSession.UserID, StoredSize: 990}
	_, err := e.svc.Upload(context.Background(), aliceSession, UploadInput{Name: "a", Size: -1}, bytes.NewReader(randomData(100, 7)))
	wantErr(t, err, domain.ErrQuotaExceeded)
	// Another user's usage does not count.
	_, err = e.svc.Upload(context.Background(), bobSession, UploadInput{Name: "a", Size: -1}, bytes.NewReader(randomData(100, 7)))
	wantErr(t, err, nil)
}

// upload stores data for sess and returns its view.
func (e *docEnv) upload(t *testing.T, sess domain.Session, name string, data []byte) domain.DocumentView {
	t.Helper()
	v, err := e.svc.Upload(context.Background(), sess, UploadInput{Name: name, Size: -1}, bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestListGetUsage(t *testing.T) {
	ctx := context.Background()
	e := newDocEnv(Limits{QuotaBytes: 5000})
	first := e.upload(t, aliceSession, "first", []byte("one"))
	e.clock.Advance(time.Second)
	second := e.upload(t, aliceSession, "second", []byte("two!"))
	e.upload(t, bobSession, "bob's", []byte("three"))

	list, err := e.svc.List(ctx, aliceSession)
	wantErr(t, err, nil)
	if len(list) != 2 || list[0] != second || list[1] != first {
		t.Fatalf("list = %+v", list)
	}

	got, err := e.svc.Get(ctx, aliceSession, first.ID)
	wantErr(t, err, nil)
	if got != first {
		t.Fatalf("get = %+v, want %+v", got, first)
	}
	_, err = e.svc.Get(ctx, bobSession, first.ID)
	wantErr(t, err, domain.ErrNotFound)
	_, err = e.svc.Get(ctx, aliceSession, "not-a-uuid")
	wantErr(t, err, domain.ErrNotFound)
	_, err = e.svc.Get(ctx, aliceSession, domain.NewID())
	wantErr(t, err, domain.ErrNotFound)

	u, err := e.svc.Usage(ctx, aliceSession)
	wantErr(t, err, nil)
	if u.Documents != 2 || u.OriginalBytes != 7 || u.StoredBytes != first.StoredSize+second.StoredSize || u.QuotaBytes != 5000 {
		t.Fatalf("usage = %+v", u)
	}

	// A session whose key does not match cannot read the metadata.
	wrongKey := aliceSession
	wrongKey.DEK = bytes.Repeat([]byte{9}, 32)
	_, err = e.svc.Get(ctx, wrongKey, first.ID)
	wantErr(t, err, domain.ErrCorrupt)
	_, err = e.svc.List(ctx, wrongKey)
	wantErr(t, err, domain.ErrCorrupt)

	e.docs.listErr = errBoom
	_, err = e.svc.List(ctx, aliceSession)
	wantErr(t, err, errBoom)
	e.docs.usageErr = errBoom
	_, err = e.svc.Usage(ctx, aliceSession)
	wantErr(t, err, errBoom)
}

func TestDelete(t *testing.T) {
	ctx := context.Background()
	e := newDocEnv(Limits{})
	v := e.upload(t, aliceSession, "a", []byte("data"))

	wantErr(t, e.svc.Delete(ctx, bobSession, v.ID), domain.ErrNotFound)
	wantErr(t, e.svc.Delete(ctx, aliceSession, "../etc"), domain.ErrNotFound)
	wantErr(t, e.svc.Delete(ctx, aliceSession, v.ID), nil)
	if committed, _, _ := e.blobs.snapshot(); committed != 0 {
		t.Fatal("blob not deleted")
	}
	_, err := e.svc.Get(ctx, aliceSession, v.ID)
	wantErr(t, err, domain.ErrNotFound)
	wantErr(t, e.svc.Delete(ctx, aliceSession, v.ID), domain.ErrNotFound)

	v = e.upload(t, aliceSession, "b", []byte("data"))
	e.blobs.deleteErr = errBoom
	wantErr(t, e.svc.Delete(ctx, aliceSession, v.ID), errBoom)
}

func TestOpenErrors(t *testing.T) {
	ctx := context.Background()
	data := textData(200 << 10)

	cases := []struct {
		name       string
		acceptZstd bool
		setup      func(e *docEnv, id string)
		session    domain.Session
		wantOpen   error
		wantRead   error
	}{
		{name: "other user", session: bobSession, wantOpen: domain.ErrNotFound},
		{name: "blob missing", setup: func(e *docEnv, id string) { _ = e.blobs.Delete(ctx, id) }, wantOpen: domain.ErrNotFound},
		{name: "blob open fails", setup: func(e *docEnv, _ string) { e.blobs.openErr = errBoom }, wantOpen: errBoom},
		{name: "sealer open fails", setup: func(e *docEnv, _ string) { e.sealer.openErr = errBoom }, wantOpen: errBoom},
		{name: "zstd reader fails", setup: func(e *docEnv, _ string) { e.comp.readerErr = errBoom }, wantOpen: domain.ErrCorrupt},
		{name: "tampered header, zstd", acceptZstd: true, setup: tamper(0), wantRead: domain.ErrCorrupt},
		{name: "tampered header, decoded", setup: tamper(0), wantRead: domain.ErrCorrupt},
		{name: "tampered payload, decoded", setup: tamper(sealHeaderLen + 40), wantRead: domain.ErrCorrupt},
		{name: "truncated payload, decoded", setup: func(e *docEnv, id string) {
			b := e.blobs.blob(id)
			e.blobs.setBlob(id, b[:len(b)/2])
		}, wantRead: domain.ErrCorrupt},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newDocEnv(Limits{})
			v := e.upload(t, aliceSession, "a", data)
			if tc.setup != nil {
				tc.setup(e, v.ID)
			}
			sess := aliceSession
			if tc.session.UserID != "" {
				sess = tc.session
			}
			c, err := e.svc.Open(ctx, sess, v.ID, tc.acceptZstd)
			wantErr(t, err, tc.wantOpen)
			if tc.wantOpen != nil {
				if _, _, open := e.blobs.snapshot(); open != 0 {
					t.Fatal("blob reader leaked on a failed open")
				}
				return
			}
			_, err = io.ReadAll(c.Body)
			wantErr(t, err, tc.wantRead)
			wantErr(t, c.Body.Close(), nil)
			wantErr(t, c.Body.Close(), nil) // idempotent
			if _, _, open := e.blobs.snapshot(); open != 0 {
				t.Fatal("Close did not release the blob")
			}
		})
	}
}

// tamper flips the byte at offset in the document's blob.
func tamper(offset int) func(e *docEnv, id string) {
	return func(e *docEnv, id string) {
		b := bytes.Clone(e.blobs.blob(id))
		b[offset] ^= 0xff
		e.blobs.setBlob(id, b)
	}
}

func TestTickets(t *testing.T) {
	ctx := context.Background()
	e := newDocEnv(Limits{TicketTTL: time.Minute})
	data := []byte("ticketed document")
	v := e.upload(t, aliceSession, "a", data)

	sess := aliceSession
	sess.DEK = bytes.Clone(aliceSession.DEK)
	ticket, exp, err := e.svc.CreateTicket(ctx, sess, v.ID)
	wantErr(t, err, nil)
	if !exp.Equal(e.clock.Now().Add(time.Minute)) {
		t.Fatalf("expires at %v", exp)
	}
	clear(sess.DEK) // e.g. logout wiping the session key: the ticket holds its own copy

	c, err := e.svc.OpenTicket(ctx, ticket, false)
	wantErr(t, err, nil)
	if got := readAll(t, c); !bytes.Equal(got, data) || c.Document != v {
		t.Fatalf("ticket content = %q, %+v", got, c.Document)
	}
	_, err = e.svc.OpenTicket(ctx, ticket, false)
	wantErr(t, err, domain.ErrNotFound) // single use

	ticket, _, err = e.svc.CreateTicket(ctx, aliceSession, v.ID)
	wantErr(t, err, nil)
	c, err = e.svc.OpenTicket(ctx, ticket, true)
	wantErr(t, err, nil)
	if c.Encoding != domain.EncodingZstd || !bytes.Equal(unzstd(t, readAll(t, c)), data) {
		t.Fatal("zstd ticket content differs")
	}

	ticket, _, err = e.svc.CreateTicket(ctx, aliceSession, v.ID)
	wantErr(t, err, nil)
	e.clock.Advance(time.Minute)
	_, err = e.svc.OpenTicket(ctx, ticket, false)
	wantErr(t, err, domain.ErrNotFound) // expired

	_, err = e.svc.OpenTicket(ctx, "unknown", false)
	wantErr(t, err, domain.ErrNotFound)
	_, _, err = e.svc.CreateTicket(ctx, bobSession, v.ID)
	wantErr(t, err, domain.ErrNotFound)
	_, _, err = e.svc.CreateTicket(ctx, aliceSession, "bad id")
	wantErr(t, err, domain.ErrNotFound)

	e.tickets.createErr = errBoom
	_, _, err = e.svc.CreateTicket(ctx, aliceSession, v.ID)
	wantErr(t, err, errBoom)
}

func TestTicketDefaultTTL(t *testing.T) {
	e := newDocEnv(Limits{})
	v := e.upload(t, aliceSession, "a", []byte("x"))
	_, exp, err := e.svc.CreateTicket(context.Background(), aliceSession, v.ID)
	wantErr(t, err, nil)
	if !exp.Equal(e.clock.Now().Add(defaultTicketTTL)) {
		t.Fatalf("expires at %v", exp)
	}
}

func TestNormalizeSHA256(t *testing.T) {
	upper := strings.ToUpper(hexSHA([]byte("x")))
	got, err := normalizeSHA256(upper)
	if err != nil || got != hexSHA([]byte("x")) {
		t.Fatalf("normalizeSHA256 = %q, %v", got, err)
	}
}

func TestUploadDoesNotLeakGoroutines(t *testing.T) {
	base := runtime.NumGoroutine()
	e := newDocEnv(Limits{MaxUploadBytes: 1000})
	text := textData(100 << 10)
	for _, body := range [][]byte{zstdOf(t, text), text, append(zstdOf(t, []byte("x")), 1, 2, 3)} {
		_, _ = e.svc.Upload(context.Background(), aliceSession, UploadInput{Name: "a", Encoding: domain.EncodingZstd, Size: -1}, bytes.NewReader(body))
	}
	checkNoGoroutineLeak(t, base)
}

// A request that was already authenticated when the account was blocked can still create a
// ticket after the revocation.
func TestTicketOfInactiveOwner(t *testing.T) {
	ctx := context.Background()
	e := newDocEnv(Limits{TicketTTL: time.Minute, DefaultMaxDocuments: 10})
	users := newFakeUsers()
	e.svc.Users = users
	wantErr(t, users.Create(ctx, domain.User{ID: aliceSession.UserID, Nickname: "alice", Status: domain.UserInactive}), nil)
	v := e.upload(t, aliceSession, "a", []byte("data"))
	ticket, _, err := e.svc.CreateTicket(ctx, aliceSession, v.ID)
	wantErr(t, err, nil)
	_, err = e.svc.OpenTicket(ctx, ticket, false)
	wantErr(t, err, domain.ErrNotFound)
}
