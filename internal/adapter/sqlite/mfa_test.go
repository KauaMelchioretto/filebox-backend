package sqlite

import (
	"bytes"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/KauaMelchioretto/filebox-backend/internal/domain"
)

func mustExec(t *testing.T, db *DB, q string, args ...any) {
	t.Helper()
	if _, err := db.sql.ExecContext(t.Context(), q, args...); err != nil {
		t.Fatal(err)
	}
}

func checkCount(t *testing.T, db *DB, want int, q string, args ...any) {
	t.Helper()
	var n int
	if err := db.sql.QueryRowContext(t.Context(), q, args...).Scan(&n); err != nil || n != want {
		t.Fatalf("%s: got %d, want %d, err %v", q, n, want, err)
	}
}

func TestT01AccountsMigrationFromV4(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "v4.db")
	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	old := &DB{sql: raw}
	migs, err := loadMigrations(migrationsFS)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range migs {
		if m.version > 4 {
			break
		}
		if err := old.apply(ctx, m); err != nil {
			t.Fatal(err)
		}
	}
	checkCount(t, old, 4, "PRAGMA user_version")
	mustExec(t, old, `INSERT INTO users(id,nickname,password_hash,wrapped_key,created_at,role,recovery_wrapped_key)
 VALUES ('u','alice','hash',x'01',1,'admin',x'02')`)
	mustExec(t, old, `INSERT INTO documents(id,owner_id,blob_id,sealed_meta,size,compressed_size,stored_size,created_at)
 VALUES ('d','u','d',x'03',10,9,12,2)`)
	mustExec(t, old, `INSERT INTO conversions(id,owner_id,source_id,target,status,created_at) VALUES('c','u','d','md','queued',3)`)
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		db, err := Open(ctx, path)
		if err != nil {
			t.Fatal(err)
		}
		u, err := NewUserRepo(db).GetByNickname(ctx, "ALICE")
		if err != nil || u.Status != domain.UserActive || u.MFARequiredAtSignup || !u.MFARemindAfter.IsZero() ||
			u.Role != domain.RoleAdmin || u.PasswordHash != "hash" || !bytes.Equal(u.WrappedKey, []byte{1}) || !bytes.Equal(u.RecoveryWrappedKey, []byte{2}) {
			t.Fatal("migrated account", err)
		}
		if doc, err := NewDocumentRepo(db).Get(ctx, "u", "d"); err != nil || doc.BlobID != "d" || doc.StoredSize != 12 {
			t.Fatal(doc, err)
		}
		checkCount(t, db, 1, `SELECT count(*) FROM conversions WHERE id='c' AND owner_id='u'`)
		checkCount(t, db, 0, `SELECT count(*) FROM mfa_policy`)
		if _, err := db.sql.ExecContext(ctx, `UPDATE users SET status='other'`); err == nil {
			t.Fatal("invalid status accepted")
		}
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestT02SignupCutoff(t *testing.T) {
	ctx := t.Context()
	db := openTemp(t)
	users, mfa, accounts := NewUserRepo(db), NewMFARepo(db), NewAccountRepo(db)
	now := time.Now().UTC()
	before, forced := mkUser("before"), mkUser("forced")
	forced.MFARequiredAtSignup = true
	for _, u := range []domain.User{before, forced} {
		if err := users.Create(ctx, u); err != nil {
			t.Fatal(err)
		}
	}
	inv := domain.Invite{ID: domain.NewID(), CreatedBy: before.ID, CodeHash: []byte("test"), CreatedAt: now, ExpiresAt: now.Add(time.Hour)}
	if err := NewInviteRepo(db).Create(ctx, inv); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := mfa.SignupCutoff(ctx); ok || err != nil {
		t.Fatal(ok, err)
	}
	// Observe SQLite's serialization order independently of goroutine scheduling.
	mustExec(t, db, `CREATE TEMP TABLE events(id TEXT);
 CREATE TEMP TRIGGER signup AFTER INSERT ON users BEGIN INSERT INTO events VALUES(NEW.id); END;
 CREATE TEMP TRIGGER cutoff AFTER INSERT ON mfa_policy BEGIN INSERT INTO events VALUES('cutoff'); END;`)
	start := make(chan struct{})
	results := make(chan error, 24)
	for i := range cap(results) {
		go func() {
			<-start
			if i%6 == 0 {
				_, err := mfa.StartSignupCutoff(ctx, now)
				results <- err
				return
			}
			results <- users.Create(ctx, mkUser(fmt.Sprintf("user%d", i)))
		}()
	}
	close(start)
	for range cap(results) {
		if err := <-results; err != nil {
			t.Fatal(err)
		}
	}
	checkCount(t, db, 21, `SELECT count(*) FROM events`)
	checkCount(t, db, 0, `SELECT count(*) FROM events e JOIN users u ON u.id=e.id
  WHERE u.mfa_required_at_signup <> (e.rowid > (SELECT rowid FROM events WHERE id='cutoff'))`)
	if started, err := mfa.StartSignupCutoff(ctx, now.Add(time.Hour)); started || err != nil {
		t.Fatal(started, err)
	}
	if since, ok, err := mfa.SignupCutoff(ctx); !ok || err != nil || !since.Equal(now) {
		t.Fatal(since, ok, err)
	}
	checkCount(t, db, 1, `SELECT count(*) FROM admin_audit WHERE action='mfa.signup_cutoff' AND result='ok'`)
	if err := accounts.SetStatus(ctx, before.ID, domain.UserInactive, domain.AuditEntry{At: now}); err != nil {
		t.Fatal(err)
	}
	after := mkUser("after")
	if err := users.CreateWithInvite(ctx, after, inv.CodeHash, now); !errors.Is(err, domain.ErrInvalidInvite) {
		t.Fatal(err)
	}
	if err := accounts.SetStatus(ctx, before.ID, domain.UserActive, domain.AuditEntry{At: now}); err != nil {
		t.Fatal(err)
	}
	if err := users.CreateWithInvite(ctx, after, inv.CodeHash, now); err != nil {
		t.Fatal(err)
	}
	direct := mkUser("direct")
	direct.Status = domain.UserActive
	if err := users.Create(ctx, direct); err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]bool{before.ID: false, forced.ID: true, after.ID: true, direct.ID: true} {
		u, err := users.GetByID(ctx, id)
		if err != nil || u.MFARequiredAtSignup != want {
			t.Fatalf("required=%t want %t err=%v", u.MFARequiredAtSignup, want, err)
		}
	}
}

func testFactor(userID string) domain.MFAFactor {
	return domain.MFAFactor{ID: domain.NewID(), UserID: userID, SealedSecret: []byte("sealed"), KeyVersion: 1, ConfirmedAt: time.Now().UTC(), LastStep: 10}
}

func testHashes() [][]byte {
	hashes := make([][]byte, domain.RecoveryCodesPerBatch)
	for i := range hashes {
		_, hashes[i] = domain.NewMFARecoveryCode()
	}
	return hashes
}

func TestT09SingleUse(t *testing.T) {
	db := openTemp(t)
	ctx := t.Context()
	mfa := NewMFARepo(db)
	u := mkUser("alice")
	if err := NewUserRepo(db).Create(ctx, u); err != nil {
		t.Fatal(err)
	}
	f, codes := testFactor(u.ID), testHashes()
	if err := mfa.Activate(ctx, f, "", codes); err != nil {
		t.Fatal(err)
	}
	if err := mfa.AdvanceStep(ctx, u.ID, f.ID, 10); !errors.Is(err, domain.ErrInvalidCode) {
		t.Fatal("activation replay", err)
	}
	if _, err := mfa.ConsumeRecoveryCode(ctx, "other", f.ID, codes[0], f.ConfirmedAt); !errors.Is(err, domain.ErrInvalidCode) {
		t.Fatal(err)
	}
	for _, consume := range []func() error{
		func() error { return mfa.AdvanceStep(ctx, u.ID, f.ID, 11) },
		func() error {
			left, err := mfa.ConsumeRecoveryCode(ctx, u.ID, f.ID, codes[0], f.ConfirmedAt)
			if err == nil && left != 9 {
				return fmt.Errorf("remaining: %d", left)
			}
			return err
		},
	} {
		results := make(chan error, 16)
		start := make(chan struct{})
		for range cap(results) {
			go func() { <-start; results <- consume() }()
		}
		close(start)
		wins := 0
		for range cap(results) {
			if err := <-results; err == nil {
				wins++
			} else if !errors.Is(err, domain.ErrInvalidCode) {
				t.Fatal(err)
			}
		}
		if wins != 1 {
			t.Fatalf("successful attempts: %d", wins)
		}
	}
	if n, err := mfa.RecoveryCodesLeft(ctx, u.ID); err != nil || n != 9 {
		t.Fatal(n, err)
	}
	if got, err := mfa.Factor(ctx, u.ID); err != nil || got.LastStep != 11 {
		t.Fatal(got.LastStep, err)
	}
}

func TestFactorLifecycleAndRotation(t *testing.T) {
	db := openTemp(t)
	ctx := t.Context()
	mfa, users := NewMFARepo(db), NewUserRepo(db)
	u := mkUser("alice")
	u.MFARemindAfter = u.CreatedAt.Add(time.Hour)
	if err := users.Create(ctx, u); err != nil {
		t.Fatal(err)
	}
	checkReminder := func(want time.Time) {
		t.Helper()
		got, err := users.GetByID(ctx, u.ID)
		if err != nil || !got.MFARemindAfter.Equal(want) {
			t.Fatal(got.MFARemindAfter, want, err)
		}
	}
	checkReminder(u.MFARemindAfter)
	f, g := testFactor(u.ID), testFactor(u.ID)
	codes := testHashes()
	if err := mfa.Activate(ctx, f, "", codes); err != nil {
		t.Fatal(err)
	}
	checkReminder(time.Time{})
	for _, id := range []string{"", "stale"} {
		if err := mfa.Activate(ctx, g, id, testHashes()); !errors.Is(err, domain.ErrMFAAlreadyEnabled) {
			t.Fatal(err)
		}
	}
	invalid := [][]byte{codes[0], codes[0]}
	if err := mfa.Activate(ctx, g, f.ID, invalid); err == nil {
		t.Fatal("bad batch accepted")
	}
	if err := mfa.ReplaceRecoveryCodes(ctx, u.ID, f.ID, invalid); err == nil {
		t.Fatal("bad replacement accepted")
	}
	if _, err := mfa.ConsumeRecoveryCode(ctx, u.ID, f.ID, codes[0], u.CreatedAt); err != nil {
		t.Fatal("rollback lost original code", err)
	}
	if err := mfa.Activate(ctx, g, f.ID, testHashes()); err != nil {
		t.Fatal(err)
	}
	if err := mfa.Disable(ctx, u.ID, f.ID, u.CreatedAt); !errors.Is(err, domain.ErrMFANotEnabled) {
		t.Fatal(err)
	}
	if err := mfa.ReplaceRecoveryCodes(ctx, u.ID, f.ID, codes); !errors.Is(err, domain.ErrMFANotEnabled) {
		t.Fatal(err)
	}
	if err := mfa.AdvanceStep(ctx, u.ID, f.ID, 12); !errors.Is(err, domain.ErrInvalidCode) {
		t.Fatal(err)
	}
	if _, err := mfa.ConsumeRecoveryCode(ctx, u.ID, g.ID, codes[1], u.CreatedAt); !errors.Is(err, domain.ErrInvalidCode) {
		t.Fatal(err)
	}
	if err := mfa.ReplaceRecoveryCodes(ctx, u.ID, g.ID, codes); err != nil {
		t.Fatal(err)
	}
	if _, err := mfa.ConsumeRecoveryCode(ctx, u.ID, g.ID, codes[1], u.CreatedAt); err != nil {
		t.Fatal(err)
	}
	old, err := mfa.FactorsWithOldKey(ctx, 2)
	if err != nil || len(old) != 1 || old[0].ID != g.ID {
		t.Fatal("old factors", err)
	}
	if err := mfa.Reseal(ctx, old[0], []byte("new"), 2); err != nil {
		t.Fatal(err)
	}
	if err := mfa.Reseal(ctx, old[0], []byte("stale"), 3); err != nil {
		t.Fatal(err)
	}
	if got, err := mfa.Factor(ctx, u.ID); err != nil || string(got.SealedSecret) != "new" || got.KeyVersion != 2 {
		t.Fatal("reseal", err)
	}
	if err := mfa.Disable(ctx, u.ID, g.ID, u.CreatedAt); err != nil {
		t.Fatal(err)
	}
	checkReminder(u.CreatedAt)
	if _, err := mfa.Factor(ctx, u.ID); !errors.Is(err, domain.ErrNotFound) {
		t.Fatal(err)
	}
	if err := mfa.SetRemindAfter(ctx, u.ID, u.MFARemindAfter); err != nil {
		t.Fatal(err)
	}
	checkReminder(u.MFARemindAfter)
	if err := mfa.SetRemindAfter(ctx, "missing", u.CreatedAt); !errors.Is(err, domain.ErrNotFound) {
		t.Fatal(err)
	}
	if err := mfa.Activate(ctx, testFactor(u.ID), "", testHashes()); err != nil {
		t.Fatal(err)
	}
	mustExec(t, db, `DELETE FROM users WHERE id=?`, u.ID)
	checkCount(t, db, 0, `SELECT count(*) FROM mfa_factors`)
	checkCount(t, db, 0, `SELECT count(*) FROM mfa_recovery_codes`)
}
