package sqlite

import (
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/KauaMelchioretto/filebox-backend/internal/domain"
)

func TestADM05ConcurrentLastAdmin(t *testing.T) {
	for _, mode := range []string{"deactivate", "delete", "mixed"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			db := openTemp(t)
			users, accounts := NewUserRepo(db), NewAccountRepo(db)
			a, b := mkUser("alice"), mkUser("bob")
			for _, u := range []domain.User{a, b} {
				u.Role = domain.RoleAdmin
				if err := users.Create(ctx, u); err != nil {
					t.Fatal(err)
				}
			}
			start := make(chan struct{})
			results := make(chan error, 2)
			for _, id := range []string{a.ID, b.ID} {
				go func() {
					<-start
					e := domain.AuditEntry{At: time.Now()}
					if mode == "delete" || mode == "mixed" && id == a.ID {
						results <- accounts.BeginDeletion(ctx, id, e)
					} else {
						results <- accounts.SetStatus(ctx, id, domain.UserInactive, e)
					}
				}()
			}
			close(start)
			first, second := <-results, <-results
			if first != nil {
				first, second = second, first
			}
			if first != nil || !errors.Is(second, domain.ErrLastAdmin) {
				t.Fatal(first, second)
			}
			checkCount(t, db, 1, `SELECT count(*) FROM users WHERE role='admin' AND status='active'`)
			checkCount(t, db, 1, `SELECT count(*) FROM admin_audit`)
		})
	}
}

func TestADM03SharedAndForeignDocuments(t *testing.T) {
	db := openTemp(t)
	ctx := t.Context()
	users, docs, accounts := NewUserRepo(db), NewDocumentRepo(db), NewAccountRepo(db)
	a, b := mkUser("alice"), mkUser("bob")
	for _, u := range []domain.User{a, b} {
		if err := users.Create(ctx, u); err != nil {
			t.Fatal(err)
		}
	}
	d := mkDoc(a.ID, a.CreatedAt, 10, 7)
	other := mkDoc(b.ID, b.CreatedAt, 10, 7)
	shared := mkDoc(a.ID, a.CreatedAt, 10, 7)
	shared.BlobID = d.ID
	for _, doc := range []domain.Document{d, shared, other} {
		if err := docs.Create(ctx, doc); err != nil {
			t.Fatal(err)
		}
	}
	if list, err := docs.List(ctx, a.ID); err != nil || len(list) != 2 || list[0].BlobID != list[1].BlobID {
		t.Fatal("shared listing", err)
	}
	e := domain.AuditEntry{At: a.CreatedAt, ActorID: b.ID, CorrelationID: "request"}
	if err := accounts.DeleteDocument(ctx, b.ID, d.ID, e); !errors.Is(err, domain.ErrNotFound) {
		t.Fatal(err)
	}
	checkCount(t, db, 0, `SELECT count(*) FROM admin_audit`)
	if err := accounts.DeleteDocument(ctx, a.ID, d.ID, e); err != nil {
		t.Fatal(err)
	}
	checkCount(t, db, 0, `SELECT count(*) FROM pending_blobs`)
	checkCount(t, db, 1, `SELECT count(*) FROM admin_audit WHERE action='document.delete' AND actor_id=? AND target_user_id=? AND target_document_id=? AND correlation_id='request'`, b.ID, a.ID, d.ID)
	// Even a legacy cross-owner reference must prevent file removal.
	mustExec(t, db, `UPDATE documents SET blob_id=? WHERE id=?`, d.ID, other.ID)
	if err := accounts.DeleteDocument(ctx, a.ID, shared.ID, e); err != nil {
		t.Fatal(err)
	}
	checkCount(t, db, 0, `SELECT count(*) FROM pending_blobs`)
	if orphan, err := docs.Delete(ctx, b.ID, other.ID); err != nil || orphan != d.ID {
		t.Fatal(orphan, err)
	}
	if n, err := accounts.PendingBlobsOf(ctx, b.ID); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	fresh := mkDoc(a.ID, a.CreatedAt, 9, 6)
	if err := docs.Create(ctx, fresh); err != nil {
		t.Fatal(err)
	}
	if err := accounts.DeleteDocument(ctx, a.ID, fresh.ID, e); err != nil {
		t.Fatal(err)
	}
	if n, err := accounts.PendingBlobsOf(ctx, a.ID); err != nil || n != 1 {
		t.Fatal(n, err)
	}
}

func TestInactiveOwnerCannotPublish(t *testing.T) {
	db := openTemp(t)
	ctx := t.Context()
	docs, accounts, jobs := NewDocumentRepo(db), NewAccountRepo(db), NewConversionRepo(db)
	u := mkUser("alice")
	if err := NewUserRepo(db).Create(ctx, u); err != nil {
		t.Fatal(err)
	}
	source := mkDoc(u.ID, u.CreatedAt, 8, 6)
	if err := docs.Create(ctx, source); err != nil {
		t.Fatal(err)
	}
	output := mkDoc(u.ID, u.CreatedAt, 4, 3)
	job := domain.Conversion{ID: output.ID, OwnerID: u.ID, SourceID: source.ID, Target: "md", CreatedAt: u.CreatedAt}
	if err := jobs.Enqueue(ctx, job); err != nil {
		t.Fatal(err)
	}
	if ok, err := jobs.Start(ctx, job, u.CreatedAt); !ok || err != nil {
		t.Fatal(ok, err)
	}
	for range 2 {
		if err := accounts.SetStatus(ctx, u.ID, domain.UserInactive, domain.AuditEntry{At: u.CreatedAt}); err != nil {
			t.Fatal(err)
		}
	}
	checkCount(t, db, 1, `SELECT count(*) FROM admin_audit`)
	for _, output.BlobID = range []string{"", source.ID} {
		if err := docs.Create(ctx, output); !errors.Is(err, domain.ErrAccountInactive) {
			t.Fatal("upload", err)
		}
		if err := jobs.Complete(ctx, output, 10, 0, u.CreatedAt, nil); !errors.Is(err, domain.ErrAccountInactive) {
			t.Fatal("conversion", err)
		}
	}
	output.BlobID = "missing"
	if err := docs.Create(ctx, output); !errors.Is(err, domain.ErrNotFound) {
		t.Fatal(err)
	}
	checkCount(t, db, 1, `SELECT count(*) FROM documents`)
	checkCount(t, db, 1, `SELECT count(*) FROM conversions WHERE status='running'`)
}

func TestADM04ResumeDeletion(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "accounts.db")
	db, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	users, docs, accounts := NewUserRepo(db), NewDocumentRepo(db), NewAccountRepo(db)
	u := mkUser("alice")
	u.RecoveryWrappedKey = []byte{7}
	if err := users.Create(ctx, u); err != nil {
		t.Fatal(err)
	}
	if err := NewMFARepo(db).Activate(ctx, testFactor(u.ID), "", testHashes()); err != nil {
		t.Fatal(err)
	}
	now := u.CreatedAt
	original, copy := mkDoc(u.ID, now, 5, 3), mkDoc(u.ID, now, 5, 3)
	copy.BlobID = original.ID
	for _, d := range []domain.Document{original, copy} {
		if err := docs.Create(ctx, d); err != nil {
			t.Fatal(err)
		}
	}
	mustExec(t, db, `INSERT INTO conversions(id,owner_id,source_id,target,status,created_at)
 VALUES('running',?,?,'md','running',1),('waiting',?,?,'md','queued',1)`, u.ID, original.ID, u.ID, original.ID)
	mustExec(t, db, `INSERT INTO invites(id,code_hash,created_by,created_at,expires_at,used_at)
 VALUES('unused',x'01',?,1,2,NULL),('used',x'02',?,1,2,2)`, u.ID, u.ID)
	e := domain.AuditEntry{ID: domain.NewID(), At: now, ActorID: "admin", CorrelationID: "request"}
	if err := accounts.BeginDeletion(ctx, u.ID, e); err != nil {
		t.Fatal(err)
	}
	got, err := users.GetByID(ctx, u.ID)
	if err != nil || got.Status != domain.UserDeleting || got.Nickname != u.Nickname || got.PasswordHash != "" || len(got.WrappedKey) != 0 || got.RecoveryWrappedKey != nil {
		t.Fatal("incomplete credential wipe", err)
	}
	if err := users.UpdateCredentials(ctx, u.ID, got.Credentials(), u.Credentials()); !errors.Is(err, domain.ErrInvalidCredentials) {
		t.Fatal(err)
	}
	if err := accounts.SetStatus(ctx, u.ID, domain.UserActive, e); !errors.Is(err, domain.ErrAccountDeleting) {
		t.Fatal(err)
	}
	if err := docs.Create(ctx, original); !errors.Is(err, domain.ErrAccountInactive) {
		t.Fatal(err)
	}
	for _, table := range []string{"documents", "conversions", "mfa_factors", "mfa_recovery_codes"} {
		checkCount(t, db, 0, "SELECT count(*) FROM "+table)
	}
	checkCount(t, db, 1, `SELECT count(*) FROM invites WHERE id='unused' AND revoked_at=?`, toNanos(now))
	checkCount(t, db, 1, `SELECT count(*) FROM invites WHERE id='used' AND revoked_at IS NULL`)
	queue, err := accounts.PendingBlobs(ctx, 10)
	if err != nil || len(queue) != 2 {
		t.Fatal(queue, err)
	}
	for _, b := range queue {
		if b.OwnerID != u.ID || (b.BlobID != original.ID && b.BlobID != "running") {
			t.Fatal(b)
		}
	}
	if err := accounts.PostponeBlob(ctx, queue[0].BlobID, now); err != nil {
		t.Fatal(err)
	}
	if head, err := accounts.PendingBlobs(ctx, 1); err != nil || len(head) != 1 || head[0] != queue[1] {
		t.Fatal(head, err)
	}
	if err := accounts.BlobDeleted(ctx, queue[1].BlobID); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	db, err = Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	accounts = NewAccountRepo(db)
	if err := accounts.BeginDeletion(ctx, u.ID, e); err != nil {
		t.Fatal(err)
	}
	if ids, err := accounts.FinishDeletions(ctx, now); err != nil || len(ids) != 0 {
		t.Fatal(ids, err)
	}
	if pending, err := accounts.PendingBlobs(ctx, 10); err != nil || len(pending) != 1 || pending[0] != queue[0] {
		t.Fatal(pending, err)
	}
	for range 2 {
		if err := accounts.BlobDeleted(ctx, queue[0].BlobID); err != nil {
			t.Fatal(err)
		}
	}
	if ids, err := accounts.FinishDeletions(ctx, now); err != nil || len(ids) != 1 || ids[0] != u.ID {
		t.Fatal(ids, err)
	}
	if _, err := NewUserRepo(db).GetByID(ctx, u.ID); !errors.Is(err, domain.ErrNotFound) {
		t.Fatal(err)
	}
	checkCount(t, db, 1, `SELECT count(*) FROM admin_audit WHERE action='user.delete' AND target_user_id=?`, u.ID)
	checkCount(t, db, 1, `SELECT count(*) FROM admin_audit WHERE action='user.deleted' AND target_user_id=?`, u.ID)
	checkCount(t, db, 1, `SELECT count(*) FROM invites WHERE id='unused' AND revoked_at IS NOT NULL AND created_by IS NULL`)
}

func TestAuditFailureRollsBack(t *testing.T) {
	db := openTemp(t)
	ctx := t.Context()
	u := mkUser("alice")
	d := mkDoc(u.ID, u.CreatedAt, 5, 3)
	accounts := NewAccountRepo(db)
	if err := NewUserRepo(db).Create(ctx, u); err != nil {
		t.Fatal(err)
	}
	if err := NewDocumentRepo(db).Create(ctx, d); err != nil {
		t.Fatal(err)
	}
	e := domain.AuditEntry{ID: domain.NewID(), At: u.CreatedAt, Action: domain.AuditUserDelete, Result: "reauth_required"}
	if err := accounts.RecordAudit(ctx, e); err != nil {
		t.Fatal(err)
	}
	if err := accounts.DeleteDocument(ctx, u.ID, d.ID, e); err == nil {
		t.Fatal("duplicate audit accepted")
	}
	if err := accounts.BeginDeletion(ctx, u.ID, e); err == nil {
		t.Fatal("duplicate audit accepted")
	}
	checkCount(t, db, 1, `SELECT count(*) FROM users WHERE status='active' AND password_hash='hash'`)
	checkCount(t, db, 1, `SELECT count(*) FROM documents`)
	checkCount(t, db, 0, `SELECT count(*) FROM pending_blobs`)
	checkCount(t, db, 1, `SELECT count(*) FROM admin_audit WHERE result='reauth_required'`)
	mustExec(t, db, `CREATE TRIGGER reject_audit BEFORE INSERT ON admin_audit BEGIN SELECT RAISE(ABORT,'test'); END;`)
	if started, err := NewMFARepo(db).StartSignupCutoff(ctx, u.CreatedAt); err == nil || started {
		t.Fatal(started, err)
	}
	checkCount(t, db, 0, `SELECT count(*) FROM mfa_policy`)
}
