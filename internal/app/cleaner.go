package app

import (
	"context"
	"errors"
	"io/fs"
	"log/slog"
	"time"
)

const (
	cleanInterval = time.Minute
	// cleanBatch bounds what one read of the queue holds in memory.
	cleanBatch = 32
)

// Cleaner removes the files of deleted documents and accounts, and then the accounts. All its
// state is the queue in the database: a file leaves the queue only after it is gone, so a crash
// at any point repeats at most one harmless removal.
type Cleaner struct {
	accounts AccountRepository
	blobs    BlobStore
	clock    Clock
	log      *slog.Logger
	wake     chan struct{}
	// InUse, when set before Run, reports a blob that a running job may still write. Its entry
	// stays in the queue, so a crash right after the write still leads to its removal.
	InUse func(blobID string) bool
}

// NewCleaner returns a Cleaner that does nothing until Run.
func NewCleaner(accounts AccountRepository, blobs BlobStore, clock Clock, log *slog.Logger) *Cleaner {
	return &Cleaner{accounts: accounts, blobs: blobs, clock: clock, log: log, wake: make(chan struct{}, 1)}
}

// Wake asks for a pass now, or right after the current one. It never blocks.
func (c *Cleaner) Wake() {
	select {
	case c.wake <- struct{}{}:
	default:
	}
}

// Run cleans at once, every minute and on Wake, until ctx ends. Only one Run may be active.
func (c *Cleaner) Run(ctx context.Context) {
	t := time.NewTicker(cleanInterval)
	defer t.Stop()
	for {
		if err := c.clean(ctx); err != nil && ctx.Err() == nil {
			c.log.Error("account clean-up interrupted", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-c.wake:
		}
	}
}

// clean tries every queued blob once and finishes the deletions with nothing left.
func (c *Cleaner) clean(ctx context.Context) error {
	failed := map[string]bool{}
	for {
		batch, err := c.accounts.PendingBlobs(ctx, cleanBatch)
		if err != nil {
			return err
		}
		tried := false
		for _, b := range batch {
			if failed[b.BlobID] {
				continue
			}
			if c.InUse != nil && c.InUse(b.BlobID) {
				failed[b.BlobID] = true
				continue
			}
			tried = true
			ok, err := c.remove(ctx, b)
			if err != nil {
				return err
			}
			if !ok {
				failed[b.BlobID] = true
			}
		}
		// Failures go to the end of the queue: a batch of nothing else means the end of it.
		if !tried {
			break
		}
	}
	ids, err := c.accounts.FinishDeletions(ctx, clockNow(c.clock))
	if err != nil {
		return err
	}
	for _, id := range ids {
		c.log.Info("account deleted", "user_id", id)
	}
	return nil
}

// remove deletes one file and takes it off the queue. ok is false when the file could not be
// deleted and was postponed; an error means the queue itself is not usable now.
func (c *Cleaner) remove(ctx context.Context, b PendingBlob) (ok bool, err error) {
	if err := c.blobs.Delete(ctx, b.BlobID); err != nil {
		if ctx.Err() != nil {
			return false, ctx.Err()
		}
		c.log.Warn("file not deleted, will retry", "blob_id", b.BlobID, "owner_id", b.OwnerID, "err", withoutPath(err))
		return false, c.accounts.PostponeBlob(ctx, b.BlobID, clockNow(c.clock))
	}
	return true, c.accounts.BlobDeleted(ctx, b.BlobID)
}

// withoutPath reduces a file system error to its cause; the log identifies the file by id.
func withoutPath(err error) error {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return pe.Err
	}
	return err
}
