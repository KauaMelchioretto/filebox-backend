// Package blobstore keeps opaque blobs on the local file system. Writes go to
// tmp/<id>.part and become visible only after an fsync and an atomic rename into
// blobs/ab/cd/<id>.fbx.
package blobstore

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/KauaMelchioretto/filebox-backend/internal/app"
	"github.com/KauaMelchioretto/filebox-backend/internal/domain"
)

var _ app.BlobStore = (*Store)(nil)

// Store implements app.BlobStore on a directory tree.
type Store struct {
	root     string
	tmpDir   string
	blobsDir string
	// syncDirFn replaces syncDir when set; tests use it to inject failures.
	syncDirFn func(dir string) error
}

// New creates root/tmp and root/blobs (if needed) and returns a Store.
func New(root string) (*Store, error) {
	s := &Store{
		root:     root,
		tmpDir:   filepath.Join(root, "tmp"),
		blobsDir: filepath.Join(root, "blobs"),
	}
	for _, d := range []string{s.tmpDir, s.blobsDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return nil, fmt.Errorf("blobstore: create %q: %w", d, err)
		}
	}
	return s, nil
}

func checkID(id string) error {
	if !domain.ValidID(id) {
		return fmt.Errorf("blobstore: %w: malformed blob id", domain.ErrInvalidInput)
	}
	return nil
}

func (s *Store) partPath(id string) string { return filepath.Join(s.tmpDir, id+".part") }

func (s *Store) finalPath(id string) string {
	return filepath.Join(s.blobsDir, id[0:2], id[2:4], id+".fbx")
}

// Create starts a new blob. Nothing is visible to Open until Commit succeeds.
func (s *Store) Create(ctx context.Context, id string) (app.BlobWriter, error) {
	if err := checkID(id); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("blobstore: create: %w", err)
	}
	f, err := os.OpenFile(s.partPath(id), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, fmt.Errorf("blobstore: create part: %w", err)
	}
	return &writer{store: s, id: id, f: f}, nil
}

// Open returns the committed blob, or domain.ErrNotFound.
func (s *Store) Open(ctx context.Context, id string) (io.ReadCloser, error) {
	if err := checkID(id); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("blobstore: open: %w", err)
	}
	f, err := os.Open(s.finalPath(id))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("blobstore: open: %w", domain.ErrNotFound)
	}
	if err != nil {
		return nil, fmt.Errorf("blobstore: open: %w", err)
	}
	return f, nil
}

// Delete removes the blob; an unknown id is not an error.
func (s *Store) Delete(ctx context.Context, id string) error {
	if err := checkID(id); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("blobstore: delete: %w", err)
	}
	if err := os.Remove(s.finalPath(id)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("blobstore: delete: %w", err)
	}
	return nil
}

// FreeBytes reports the space available to the store's file system.
func (s *Store) FreeBytes() (uint64, error) {
	n, err := freeBytes(s.root)
	if err != nil {
		return 0, fmt.Errorf("blobstore: free bytes: %w", err)
	}
	return n, nil
}

// CleanupTmp removes stale *.part files left by interrupted uploads. Call it at startup,
// before accepting uploads.
func (s *Store) CleanupTmp() error {
	entries, err := os.ReadDir(s.tmpDir)
	if err != nil {
		return fmt.Errorf("blobstore: read tmp: %w", err)
	}
	var errs []error
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".part") {
			continue
		}
		if err := os.Remove(filepath.Join(s.tmpDir, e.Name())); err != nil && !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("blobstore: cleanup tmp: %w", errors.Join(errs...))
	}
	return nil
}

type state int

const (
	open state = iota
	committed
	aborted
)

type writer struct {
	mu    sync.Mutex
	store *Store
	id    string
	f     *os.File
	st    state
}

// Write appends p to the part file.
func (w *writer) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.st != open {
		return 0, errors.New("blobstore: write on finished writer")
	}
	return w.f.Write(p)
}

// Commit fsyncs the part file and atomically publishes it. It is idempotent and fails
// after Abort.
func (w *writer) Commit() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	switch w.st {
	case committed:
		return nil
	case aborted:
		return errors.New("blobstore: commit after abort")
	}
	part := w.store.partPath(w.id)
	if err := w.f.Sync(); err != nil {
		w.discard(part)
		return fmt.Errorf("blobstore: sync part: %w", err)
	}
	if err := w.f.Close(); err != nil {
		w.discard(part)
		return fmt.Errorf("blobstore: close part: %w", err)
	}
	final := w.store.finalPath(w.id)
	dir := filepath.Dir(final)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		_ = os.Remove(part)
		w.st = aborted
		return fmt.Errorf("blobstore: create blob dir: %w", err)
	}
	if err := os.Rename(part, final); err != nil {
		_ = os.Remove(part)
		w.st = aborted
		return fmt.Errorf("blobstore: publish blob: %w", err)
	}
	if err := w.store.syncDirectory(dir); err != nil {
		// A failed Commit must leave nothing visible (app.BlobWriter): the caller treats
		// the blob as never written, so a published one would be orphaned on disk.
		err = fmt.Errorf("blobstore: sync dir: %w", err)
		if rerr := os.Remove(final); rerr != nil && !errors.Is(rerr, fs.ErrNotExist) {
			err = errors.Join(err, fmt.Errorf("blobstore: unpublish blob: %w", rerr))
		}
		w.st = aborted
		return err
	}
	w.st = committed
	return nil
}

// syncDirectory fsyncs dir with syncDirFn when set (tests), syncDir otherwise.
func (s *Store) syncDirectory(dir string) error {
	if s.syncDirFn != nil {
		return s.syncDirFn(dir)
	}
	return syncDir(dir)
}

// discard closes and removes the part file after a failed commit step.
func (w *writer) discard(part string) {
	_ = w.f.Close()
	_ = os.Remove(part)
	w.st = aborted
}

// Abort discards the part file. It is idempotent and a no-op after Commit.
func (w *writer) Abort() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.st != open {
		return nil
	}
	w.st = aborted
	_ = w.f.Close()
	if err := os.Remove(w.store.partPath(w.id)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("blobstore: abort: %w", err)
	}
	return nil
}
