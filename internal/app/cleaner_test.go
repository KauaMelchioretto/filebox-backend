package app

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/KauaMelchioretto/filebox-backend/internal/domain"
)

// pickyBlobs refuses to delete the blobs in broken, and calls onDelete before the others.
type pickyBlobs struct {
	*fakeBlobs
	mu       sync.Mutex
	broken   map[string]bool
	tries    int
	onDelete func(id string)
}

func (p *pickyBlobs) Delete(ctx context.Context, id string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.tries++
	if err := ctx.Err(); err != nil {
		return err
	}
	if p.broken[id] {
		return &fs.PathError{Op: "remove", Path: "/data/private-path/" + id, Err: errors.New("input/output error")}
	}
	if p.onDelete != nil {
		p.onDelete(id)
	}
	return p.fakeBlobs.Delete(ctx, id)
}

func (p *pickyBlobs) set(broken map[string]bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.broken = broken
}

type cleanEnv struct {
	accounts *fakeAccounts
	blobs    *pickyBlobs
	log      bytes.Buffer
	cleaner  *Cleaner
	owner    string
}

// newCleanEnv queues n blobs of an account being deleted.
func newCleanEnv(t *testing.T, n int) *cleanEnv {
	t.Helper()
	e := &cleanEnv{accounts: &fakeAccounts{users: newFakeUsers()}, blobs: &pickyBlobs{fakeBlobs: newFakeBlobs()}, owner: domain.NewID()}
	u := domain.User{ID: e.owner, Nickname: "alice", Status: domain.UserDeleting}
	wantErr(t, e.accounts.users.Create(t.Context(), u), nil)
	for range n {
		id := domain.NewID()
		e.accounts.queue = append(e.accounts.queue, PendingBlob{BlobID: id, OwnerID: e.owner})
		e.blobs.setBlob(id, []byte("x"))
	}
	e.cleaner = NewCleaner(e.accounts, e.blobs, newFakeClock(), slog.New(slog.NewTextHandler(&e.log, nil)))
	return e
}

func (e *cleanEnv) finished() bool {
	_, err := e.accounts.users.GetByID(context.Background(), e.owner)
	return errors.Is(err, domain.ErrNotFound)
}

func (e *cleanEnv) files() int {
	n, _, _ := e.blobs.snapshot()
	return n
}

// More failures than a batch, all at the front, do not hold back the others; each file is
// tried once per pass and the failures again a minute later.
func TestCleanerRetriesFailures(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const total, bad = 3 * cleanBatch, cleanBatch + 3
		e := newCleanEnv(t, total)
		broken := map[string]bool{}
		for _, b := range e.accounts.queue[:bad] {
			broken[b.BlobID] = true
		}
		e.blobs.set(broken)
		go e.cleaner.Run(t.Context())
		synctest.Wait()
		if e.accounts.pending() != bad || e.files() != bad || e.blobs.tries != total || e.finished() {
			t.Fatalf("first pass: %d queued, %d files, %d tries, finished %v", e.accounts.pending(), e.files(), e.blobs.tries, e.finished())
		}
		logged := e.log.String()
		if !strings.Contains(logged, "input/output error") || !strings.Contains(logged, "owner_id="+e.owner) {
			t.Fatalf("log = %s", logged)
		}
		if strings.Contains(logged, "private-path") || strings.Contains(logged, "alice") {
			t.Fatalf("the log has more than ids: %s", logged)
		}

		e.blobs.set(nil)
		time.Sleep(cleanInterval - time.Second)
		synctest.Wait()
		if e.files() != bad {
			t.Fatal("retried before the interval")
		}
		time.Sleep(time.Second)
		synctest.Wait()
		if e.accounts.pending() != 0 || e.files() != 0 || !e.finished() {
			t.Fatalf("after the retry: %d queued, %d files, finished %v", e.accounts.pending(), e.files(), e.finished())
		}
	})
}

func TestCleanerWakeAndStop(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newCleanEnv(t, 1)
		e.blobs.set(map[string]bool{e.accounts.queue[0].BlobID: true})
		ctx, cancel := context.WithCancel(t.Context())
		stopped := make(chan struct{})
		go func() {
			defer close(stopped)
			e.cleaner.Run(ctx)
		}()
		synctest.Wait()
		e.blobs.set(nil)
		e.cleaner.Wake()
		e.cleaner.Wake() // never blocks
		synctest.Wait()
		if !e.finished() {
			t.Fatal("Wake did not start a pass")
		}
		cancel()
		<-stopped
	})
}

// A file leaves the queue only after it is gone, wherever a pass stops.
func TestCleanerResumes(t *testing.T) {
	t.Run("queue not updated after the removal", func(t *testing.T) {
		e := newCleanEnv(t, 2)
		boom := errors.New("disk full")
		e.blobs.onDelete = func(string) {
			e.accounts.mu.Lock()
			e.accounts.err = boom
			e.accounts.mu.Unlock()
		}
		wantErr(t, e.cleaner.clean(t.Context()), boom)
		if e.files() != 1 || e.accounts.pending() != 2 || e.finished() {
			t.Fatalf("%d files, %d queued", e.files(), e.accounts.pending())
		}
		e.blobs.onDelete, e.accounts.err = nil, nil
		wantErr(t, e.cleaner.clean(t.Context()), nil)
		if e.files() != 0 || e.accounts.pending() != 0 || !e.finished() {
			t.Fatal("the second pass did not finish")
		}
	})
	t.Run("stopped half way", func(t *testing.T) {
		e := newCleanEnv(t, 3)
		ctx, cancel := context.WithCancel(t.Context())
		e.blobs.onDelete = func(string) { cancel() }
		first := e.accounts.queue[1].BlobID
		wantErr(t, e.cleaner.clean(ctx), context.Canceled)
		if e.accounts.pending() != 2 || e.accounts.queue[0].BlobID != first {
			t.Fatalf("stopping postponed a blob: %+v", e.accounts.queue)
		}
		if e.finished() {
			t.Fatal("the account was removed with files left")
		}
		e.blobs.onDelete = nil
		wantErr(t, e.cleaner.clean(t.Context()), nil)
		if e.files() != 0 || !e.finished() {
			t.Fatal("the second pass did not finish")
		}
	})
}

// The output of a running conversion may not be on disk yet. Forgetting it because there was
// nothing to delete would leave the file behind if the server died right after writing it.
func TestCleanerKeepsBlobsInUse(t *testing.T) {
	e := newCleanEnv(t, 2)
	busy := e.accounts.queue[0].BlobID
	inUse := true
	e.cleaner.InUse = func(id string) bool { return inUse && id == busy }
	wantErr(t, e.cleaner.clean(t.Context()), nil)
	if len(e.accounts.queue) != 1 || e.accounts.queue[0].BlobID != busy || e.finished() {
		t.Fatalf("queue = %v, finished = %v", e.accounts.queue, e.finished())
	}
	inUse = false
	wantErr(t, e.cleaner.clean(t.Context()), nil)
	if len(e.accounts.queue) != 0 || !e.finished() {
		t.Fatalf("queue = %v, finished = %v", e.accounts.queue, e.finished())
	}
}
