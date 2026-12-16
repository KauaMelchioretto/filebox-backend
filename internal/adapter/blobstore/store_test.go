package blobstore

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/KauaMelchioretto/filebox-backend/internal/domain"
)

func newStore(t *testing.T) (*Store, string) {
	t.Helper()
	root := t.TempDir()
	s, err := New(root)
	if err != nil {
		t.Fatal(err)
	}
	return s, root
}

func exists(p string) bool { _, err := os.Stat(p); return err == nil }

func TestNewCreatesDirs(t *testing.T) {
	_, root := newStore(t)
	for _, d := range []string{"tmp", "blobs"} {
		if !exists(filepath.Join(root, d)) {
			t.Fatalf("%s missing", d)
		}
	}
	// root that is a file cannot host the store
	f := filepath.Join(root, "file")
	if err := os.WriteFile(f, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := New(f); err == nil {
		t.Fatal("expected error")
	}
}

func TestCommitOpenDelete(t *testing.T) {
	ctx := context.Background()
	s, root := newStore(t)
	id := domain.NewID()

	w, err := s.Create(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("hello ")); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("world")); err != nil {
		t.Fatal(err)
	}
	if !exists(filepath.Join(root, "tmp", id+".part")) {
		t.Fatal("part file missing")
	}
	if _, err := s.Open(ctx, id); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("visible before commit: %v", err)
	}
	if err := w.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := w.Commit(); err != nil {
		t.Fatalf("second commit: %v", err)
	}
	if err := w.Abort(); err != nil {
		t.Fatalf("abort after commit: %v", err)
	}
	if _, err := w.Write([]byte("x")); err == nil {
		t.Fatal("write after commit must fail")
	}
	if exists(filepath.Join(root, "tmp", id+".part")) {
		t.Fatal("part file must be gone")
	}
	want := filepath.Join(root, "blobs", id[0:2], id[2:4], id+".fbx")
	if !exists(want) {
		t.Fatalf("blob not at %s", want)
	}

	rc, err := s.Open(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(rc)
	rc.Close()
	if string(got) != "hello world" {
		t.Fatalf("content = %q", got)
	}

	if err := s.Delete(ctx, id); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete(ctx, id); err != nil {
		t.Fatalf("idempotent delete: %v", err)
	}
	if _, err := s.Open(ctx, id); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("open after delete: %v", err)
	}
}

func TestAbort(t *testing.T) {
	ctx := context.Background()
	s, root := newStore(t)
	id := domain.NewID()
	w, err := s.Create(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write([]byte("data"))
	if err := w.Abort(); err != nil {
		t.Fatal(err)
	}
	if err := w.Abort(); err != nil {
		t.Fatalf("second abort: %v", err)
	}
	if exists(filepath.Join(root, "tmp", id+".part")) {
		t.Fatal("part must be removed")
	}
	if err := w.Commit(); err == nil {
		t.Fatal("commit after abort must fail")
	}
	if _, err := w.Write([]byte("x")); err == nil {
		t.Fatal("write after abort must fail")
	}
	if _, err := s.Open(ctx, id); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("open after abort: %v", err)
	}
}

func TestInvalidIDs(t *testing.T) {
	ctx := context.Background()
	s, _ := newStore(t)
	for _, id := range []string{"", "../../etc/passwd", "abc", `..\x`, domain.NewID() + "/x", "AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA"} {
		t.Run(id, func(t *testing.T) {
			if _, err := s.Create(ctx, id); !errors.Is(err, domain.ErrInvalidInput) {
				t.Fatalf("Create: %v", err)
			}
			if _, err := s.Open(ctx, id); !errors.Is(err, domain.ErrInvalidInput) {
				t.Fatalf("Open: %v", err)
			}
			if err := s.Delete(ctx, id); !errors.Is(err, domain.ErrInvalidInput) {
				t.Fatalf("Delete: %v", err)
			}
		})
	}
}

func TestCancelledContext(t *testing.T) {
	s, _ := newStore(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	id := domain.NewID()
	if _, err := s.Create(ctx, id); !errors.Is(err, context.Canceled) {
		t.Fatalf("Create: %v", err)
	}
	if _, err := s.Open(ctx, id); !errors.Is(err, context.Canceled) {
		t.Fatalf("Open: %v", err)
	}
	if err := s.Delete(ctx, id); !errors.Is(err, context.Canceled) {
		t.Fatalf("Delete: %v", err)
	}
}

func TestCreateTwiceSameID(t *testing.T) {
	ctx := context.Background()
	s, _ := newStore(t)
	id := domain.NewID()
	w, err := s.Create(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Abort()
	if _, err := s.Create(ctx, id); err == nil {
		t.Fatal("expected error for concurrent create of same id")
	}
}

func TestCleanupTmp(t *testing.T) {
	ctx := context.Background()
	s, root := newStore(t)
	id := domain.NewID()
	w, err := s.Create(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write([]byte("partial"))
	keep := filepath.Join(root, "tmp", "keep.txt")
	if err := os.WriteFile(keep, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "tmp", "dir.part"), 0o755); err != nil {
		t.Fatal(err)
	}
	// Windows cannot delete an open file; close the handle as a restart would.
	_ = w.(*writer).f.Close()
	if err := s.CleanupTmp(); err != nil {
		t.Fatal(err)
	}
	if exists(filepath.Join(root, "tmp", id+".part")) {
		t.Fatal("stale part not removed")
	}
	if !exists(keep) || !exists(filepath.Join(root, "tmp", "dir.part")) {
		t.Fatal("non-part entries must remain")
	}
}

func TestCleanupTmpMissingDir(t *testing.T) {
	s, root := newStore(t)
	if err := os.RemoveAll(filepath.Join(root, "tmp")); err != nil {
		t.Fatal(err)
	}
	if err := s.CleanupTmp(); err == nil {
		t.Fatal("expected error")
	}
}

func TestFreeBytes(t *testing.T) {
	s, _ := newStore(t)
	n, err := s.FreeBytes()
	if err != nil || n == 0 {
		t.Fatalf("FreeBytes = %d, %v", n, err)
	}
	bad := &Store{root: filepath.Join(t.TempDir(), "missing")}
	if _, err := bad.FreeBytes(); err == nil {
		t.Fatal("expected error for missing root")
	}
}

func TestCommitFailureCleansUp(t *testing.T) {
	ctx := context.Background()
	s, root := newStore(t)
	id := domain.NewID()
	w, err := s.Create(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	// Block the shard directory with a regular file so MkdirAll fails.
	if err := os.WriteFile(filepath.Join(root, "blobs", id[0:2]), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := w.Commit(); err == nil {
		t.Fatal("expected commit error")
	}
	if exists(filepath.Join(root, "tmp", id+".part")) {
		t.Fatal("part must be removed after failed commit")
	}
	if err := w.Commit(); err == nil {
		t.Fatal("commit after failed commit must fail")
	}
}

// Regression: a directory fsync failure after the rename used to return an error while
// leaving the blob published, so the caller (which then writes no document row) orphaned it.
func TestCommitDirSyncFailureUnpublishes(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s, root := newStore(t)
	errSync := errors.New("sync dir failed")
	s.syncDirFn = func(string) error { return errSync }
	id := domain.NewID()
	w, err := s.Create(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("data")); err != nil {
		t.Fatal(err)
	}
	if err := w.Commit(); !errors.Is(err, errSync) {
		t.Fatalf("Commit = %v, want %v", err, errSync)
	}
	if _, err := s.Open(ctx, id); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("blob visible after a failed commit: %v", err)
	}
	for _, p := range []string{
		filepath.Join(root, "tmp", id+".part"),
		filepath.Join(root, "blobs", id[0:2], id[2:4], id+".fbx"),
	} {
		if exists(p) {
			t.Fatalf("%s left behind", p)
		}
	}
	if err := w.Commit(); err == nil {
		t.Fatal("commit after a failed commit must fail")
	}
	if err := w.Abort(); err != nil {
		t.Fatalf("abort after a failed commit: %v", err)
	}
}

func TestCommitSyncFailure(t *testing.T) {
	ctx := context.Background()
	s, root := newStore(t)
	id := domain.NewID()
	w, err := s.Create(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	_ = w.(*writer).f.Close() // sync on a closed file fails
	if err := w.Commit(); err == nil {
		t.Fatal("expected sync error")
	}
	if exists(filepath.Join(root, "tmp", id+".part")) {
		t.Fatal("part must be removed")
	}
}
