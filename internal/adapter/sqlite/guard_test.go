package sqlite

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/KauaMelchioretto/filebox-backend/internal/domain"
)

// Releases before schema 5 know nothing of factors or states: they must not be able to open the
// keys of an account that needs more than a password, whichever way it got there.
func TestProtectedAccountKeysAreClosedToOldReleases(t *testing.T) {
	ctx := t.Context()
	db := openTemp(t)
	users, factors, accounts := NewUserRepo(db), NewMFARepo(db), NewAccountRepo(db)
	u := mkUser("alice")
	u.WrappedKey, u.RecoveryWrappedKey = []byte{1, 2, 3}, []byte{1, 4, 5}
	if err := users.Create(ctx, u); err != nil {
		t.Fatal(err)
	}
	check := func(step string, closed bool) {
		t.Helper()
		var key, recovery []byte
		if err := db.sql.QueryRow(`SELECT wrapped_key, recovery_wrapped_key FROM users WHERE id = ?`, u.ID).Scan(&key, &recovery); err != nil {
			t.Fatal(err)
		}
		// Those releases accept only version 1 as the first byte.
		if (key[0] != 1) != closed || (recovery[0] != 1) != closed {
			t.Fatalf("%s: stored keys %v %v, want closed = %v", step, key, recovery, closed)
		}
		got, err := users.GetByID(ctx, u.ID)
		if err != nil || !bytes.Equal(got.WrappedKey, u.WrappedKey) || !bytes.Equal(got.RecoveryWrappedKey, u.RecoveryWrappedKey) {
			t.Fatalf("%s: read %+v, %v", step, got, err)
		}
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	check("created", false)
	must(factors.Activate(ctx, domain.MFAFactor{ID: "f1", UserID: u.ID, SealedSecret: []byte("s"), KeyVersion: 1}, "", nil))
	check("factor active", true)
	to := domain.Credentials{PasswordHash: "other", WrappedKey: []byte{1, 6}, RecoveryWrappedKey: []byte{1, 7}}
	must(users.UpdateCredentials(ctx, u.ID, u.Credentials(), to))
	u.PasswordHash, u.WrappedKey, u.RecoveryWrappedKey = to.PasswordHash, to.WrappedKey, to.RecoveryWrappedKey
	check("credentials changed", true)
	must(accounts.SetStatus(ctx, u.ID, domain.UserInactive, domain.AuditEntry{}))
	must(accounts.SetStatus(ctx, u.ID, domain.UserActive, domain.AuditEntry{}))
	check("active again with factor", true)
	must(factors.Disable(ctx, u.ID, "f1", time.Now()))
	check("factor off", false)
	must(accounts.SetStatus(ctx, u.ID, domain.UserInactive, domain.AuditEntry{}))
	check("inactive", true)
	must(accounts.SetStatus(ctx, u.ID, domain.UserActive, domain.AuditEntry{}))
	check("active", false)

	if _, err := factors.StartSignupCutoff(ctx, time.Now()); err != nil {
		t.Fatal(err)
	}
	u = mkUser("bob")
	u.WrappedKey, u.RecoveryWrappedKey = []byte{1, 8}, []byte{1, 9}
	must(users.Create(ctx, u))
	check("created after the cutoff", true)
}

func TestOpenRefusesNewerSchema(t *testing.T) {
	path := filepath.Join(t.TempDir(), "filebox.db")
	db, err := Open(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.sql.Exec(`PRAGMA user_version = 999`); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if db, err := Open(t.Context(), path); err == nil {
		_ = db.Close()
		t.Fatal("opened a newer schema")
	} else if !strings.Contains(err.Error(), "999") {
		t.Fatal(err)
	}
}

func TestDeletionLeavesNoKeyInTheFile(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "filebox.db")
	db, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	u := mkUser("alice")
	u.WrappedKey = append([]byte{1}, "wrapped key that must disappear"...)
	if err := NewUserRepo(db).Create(ctx, u); err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.flush(ctx) // the key reaches the main file, as in a server that has been up for a while
	if err := NewAccountRepo(db).BeginDeletion(ctx, u.ID, domain.AuditEntry{}); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{path, path + "-wal"} {
		b, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(b, []byte("must disappear")) {
			t.Fatalf("the deleted key is still in %s", filepath.Base(name))
		}
	}
}

// An invite that was being created while its author was deleted would come back to life with
// the end of the deletion, which clears its author.
func TestNoInviteFromAnAccountBeingDeleted(t *testing.T) {
	ctx := t.Context()
	db := openTemp(t)
	a, b := mkUser("alice"), mkUser("bob")
	for _, u := range []domain.User{a, b} {
		u.Role = domain.RoleAdmin
		if err := NewUserRepo(db).Create(ctx, u); err != nil {
			t.Fatal(err)
		}
	}
	if err := NewAccountRepo(db).BeginDeletion(ctx, a.ID, domain.AuditEntry{}); err != nil {
		t.Fatal(err)
	}
	_, hash := domain.NewInviteCode()
	inv := domain.Invite{ID: domain.NewID(), CodeHash: hash, CreatedBy: a.ID, CreatedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour)}
	if err := NewInviteRepo(db).Create(ctx, inv); !errors.Is(err, domain.ErrUnauthorized) {
		t.Fatal(err)
	}
}

func TestInvitesOfInactiveAdminAreSuspended(t *testing.T) {
	ctx := t.Context()
	db := openTemp(t)
	a, b := mkUser("alice"), mkUser("bob")
	for _, u := range []domain.User{a, b} {
		u.Role = domain.RoleAdmin
		if err := NewUserRepo(db).Create(ctx, u); err != nil {
			t.Fatal(err)
		}
	}
	_, hash := domain.NewInviteCode()
	invites := NewInviteRepo(db)
	if err := invites.Create(ctx, domain.Invite{ID: domain.NewID(), CodeHash: hash, CreatedBy: a.ID, CreatedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	for _, status := range []domain.UserStatus{domain.UserInactive, domain.UserActive} {
		if err := NewAccountRepo(db).SetStatus(ctx, a.ID, status, domain.AuditEntry{}); err != nil {
			t.Fatal(err)
		}
		list, err := invites.List(ctx)
		if err != nil || len(list) != 1 || list[0].Suspended != (status == domain.UserInactive) {
			t.Fatalf("%s: %+v, %v", status, list, err)
		}
	}
}
