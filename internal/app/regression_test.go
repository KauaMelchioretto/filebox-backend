package app

import (
	"bytes"
	"context"
	"encoding/binary"
	"math"
	"testing"

	"github.com/KauaMelchioretto/filebox-backend/internal/domain"
)

// skippableFrame returns a zstd skippable frame carrying n bytes of payload: it decodes to
// nothing, so only the wire limit can stop it from filling the disk.
func skippableFrame(n int) []byte {
	b := make([]byte, 8+n)
	binary.LittleEndian.PutUint32(b, 0x184D2A50)
	binary.LittleEndian.PutUint32(b[4:], uint32(n))
	return b
}

// Regression: a zstd upload used to be limited only by its decoded size, so skippable frames
// could store any amount of data despite Limits.MaxUploadBytes.
func TestUploadZstdWireLimit(t *testing.T) {
	t.Parallel()
	content := []byte("hello filebox")
	cases := []struct {
		name string
		body func(t *testing.T) []byte
		want error
	}{
		{
			name: "small skippable frame within the limit",
			body: func(t *testing.T) []byte { return append(skippableFrame(64), zstdOf(t, content)...) },
		},
		{
			name: "skippable frames beyond the limit",
			body: func(t *testing.T) []byte {
				return append(skippableFrame(zstdWireSlack+64<<10), zstdOf(t, content)...)
			},
			want: domain.ErrPayloadTooLarge,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e := newDocEnv(Limits{MaxUploadBytes: 1000})
			in := UploadInput{Name: "a.txt", Encoding: domain.EncodingZstd, Size: -1}
			v, err := e.svc.Upload(context.Background(), aliceSession, in, bytes.NewReader(tc.body(t)))
			wantErr(t, err, tc.want)
			committed, _, _ := e.blobs.snapshot()
			if tc.want != nil {
				if committed != 0 || e.docs.count() != 0 {
					t.Fatalf("refused upload left %d blobs and %d documents", committed, e.docs.count())
				}
				return
			}
			if v.Size != int64(len(content)) || committed != 1 {
				t.Fatalf("view = %+v, %d blobs committed", v, committed)
			}
		})
	}
}

func TestZstdWireLimit(t *testing.T) {
	t.Parallel()
	cases := []struct {
		limit, want int64
	}{
		{limit: 0, want: 0},
		{limit: -1, want: 0},
		{limit: 1000, want: 1000 + 3 + zstdWireSlack},
		{limit: 5 << 30, want: 5<<30 + 5<<22 + zstdWireSlack},
		{limit: math.MaxInt64, want: math.MaxInt64},
		{limit: math.MaxInt64 / 2, want: math.MaxInt64},
	}
	for _, tc := range cases {
		if got := zstdWireLimit(tc.limit); got != tc.want {
			t.Errorf("zstdWireLimit(%d) = %d, want %d", tc.limit, got, tc.want)
		}
	}
}

// Regression: a redeemed ticket's DEK copy used to stay in memory until garbage collection.
func TestOpenTicketWipesItsDEK(t *testing.T) {
	t.Parallel()
	for _, acceptZstd := range []bool{false, true} {
		e := newDocEnv(Limits{})
		data := []byte("ticketed document")
		v := e.upload(t, aliceSession, "a", data)
		ticket, _, err := e.svc.CreateTicket(context.Background(), aliceSession, v.ID)
		wantErr(t, err, nil)
		e.tickets.mu.Lock()
		dek := e.tickets.m[ticket].DEK
		e.tickets.mu.Unlock()

		c, err := e.svc.OpenTicket(context.Background(), ticket, acceptZstd)
		wantErr(t, err, nil)
		if !bytes.Equal(make([]byte, len(dek)), dek) {
			t.Fatal("ticket DEK not wiped after redemption")
		}
		got := readAll(t, c) // the stream keeps working without the DEK
		if !acceptZstd && !bytes.Equal(got, data) {
			t.Fatalf("content = %q", got)
		}
		if bytes.Equal(aliceSession.DEK, make([]byte, 32)) {
			t.Fatal("the session's own DEK was wiped")
		}
	}
}
