package app

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/KauaMelchioretto/filebox-backend/internal/domain"
)

// UpdateCredentials is the compare-and-swap of the UserRepository port.
func (f *fakeUsers) UpdateCredentials(_ context.Context, id string, from, to domain.Credentials) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for k, u := range f.byNick {
		if u.ID != id {
			continue
		}
		cur := u.Credentials()
		if cur.PasswordHash != from.PasswordHash || !bytes.Equal(cur.WrappedKey, from.WrappedKey) ||
			!bytes.Equal(cur.RecoveryWrappedKey, from.RecoveryWrappedKey) {
			return domain.ErrInvalidCredentials
		}
		u.PasswordHash, u.WrappedKey, u.RecoveryWrappedKey = to.PasswordHash, to.WrappedKey, to.RecoveryWrappedKey
		f.byNick[k] = u
		return nil
	}
	return domain.ErrInvalidCredentials
}

const newPassword = "a brand new password"

func login(t *testing.T, e *authEnv, password string) (string, domain.Session) {
	t.Helper()
	res, err := e.svc.Login(context.Background(), "alice", password)
	wantErr(t, err, nil)
	sess, err := e.svc.Authenticate(context.Background(), res.Token)
	wantErr(t, err, nil)
	return res.Token, sess
}

func TestRecover(t *testing.T) {
	ctx := context.Background()
	e := newAuthEnv()
	reg, err := e.svc.Register(ctx, "alice", goodPassword, "")
	wantErr(t, err, nil)
	if _, err := domain.ParseRecoveryKey(reg.RecoveryKey); err != nil || len(reg.RecoveryKey) != 58 {
		t.Fatalf("recovery key %q: %v", reg.RecoveryKey, err)
	}
	tok, before := login(t, e, goodPassword)

	next, err := e.svc.Recover(ctx, "ALICE", reg.RecoveryKey, newPassword)
	wantErr(t, err, nil)
	if next == reg.RecoveryKey {
		t.Fatal("recovery key was not rotated")
	}
	if _, err := e.svc.Authenticate(ctx, tok); !errors.Is(err, domain.ErrUnauthorized) {
		t.Fatalf("old session survived recovery: %v", err)
	}
	if _, err := e.svc.Login(ctx, "alice", goodPassword); !errors.Is(err, domain.ErrInvalidCredentials) {
		t.Fatalf("old password still works: %v", err)
	}
	_, after := login(t, e, newPassword)
	if !bytes.Equal(before.DEK, after.DEK) {
		t.Fatal("DEK changed: documents would become unreadable")
	}
	if _, err := e.svc.Recover(ctx, "alice", reg.RecoveryKey, newPassword); !errors.Is(err, domain.ErrInvalidCredentials) {
		t.Fatalf("old recovery key still works: %v", err)
	}
	// Lower case and without dashes is accepted.
	lower := bytes.ToLower(bytes.ReplaceAll([]byte(next), []byte("-"), nil))
	if _, err := e.svc.Recover(ctx, "alice", string(lower), goodPassword); err != nil {
		t.Fatalf("normalised key: %v", err)
	}
}

func TestRecoverFailures(t *testing.T) {
	ctx := context.Background()
	e := newAuthEnv()
	_, err := e.svc.Register(ctx, "alice", goodPassword, "")
	wantErr(t, err, nil)
	wrong := domain.NewRecoveryKey()

	_, err = e.svc.Recover(ctx, "alice", wrong, "short")
	wantErr(t, err, domain.ErrInvalidInput)
	_, err = e.svc.Recover(ctx, "nobody", wrong, newPassword)
	wantErr(t, err, domain.ErrInvalidCredentials)
	_, err = e.svc.Recover(ctx, "alice", "not-a-key", newPassword)
	wantErr(t, err, domain.ErrInvalidCredentials)
	_, err = e.svc.Recover(ctx, "alice", wrong, newPassword)
	wantErr(t, err, domain.ErrInvalidCredentials)
	_, err = e.svc.Recover(ctx, "alice", wrong, newPassword) // 3rd failure for alice locks
	wantErr(t, err, domain.ErrInvalidCredentials)
	_, err = e.svc.Recover(ctx, "alice", wrong, newPassword)
	var ra *domain.RetryAfterError
	if !errors.As(err, &ra) {
		t.Fatalf("error = %v, want lock-out", err)
	}
	if _, err := e.svc.Login(ctx, "alice", goodPassword); !errors.As(err, &ra) {
		t.Fatalf("login during lock-out: %v", err)
	}
}

func TestRecoverUserWithoutRecoveryKey(t *testing.T) {
	ctx := context.Background()
	e := newAuthEnv()
	wantErr(t, e.svc.EnsureAdmin(ctx, "alice", goodPassword), nil)
	_, err := e.svc.Recover(ctx, "alice", domain.NewRecoveryKey(), newPassword)
	wantErr(t, err, domain.ErrInvalidCredentials)

	tok, sess := login(t, e, goodPassword)
	_, err = e.svc.RegenerateRecoveryKey(ctx, sess, tok, "wrong password", "")
	wantErr(t, err, domain.ErrInvalidCredentials)
	key, err := e.svc.RegenerateRecoveryKey(ctx, sess, tok, goodPassword, "")
	wantErr(t, err, nil)
	again, err := e.svc.RegenerateRecoveryKey(ctx, sess, tok, goodPassword, "")
	wantErr(t, err, nil)
	if _, err := e.svc.Recover(ctx, "alice", key, newPassword); !errors.Is(err, domain.ErrInvalidCredentials) {
		t.Fatalf("replaced recovery key still works: %v", err)
	}
	if _, err := e.svc.Recover(ctx, "alice", again, newPassword); err != nil {
		t.Fatalf("regenerated key: %v", err)
	}
}

func TestChangePassword(t *testing.T) {
	ctx := context.Background()
	e := newAuthEnv()
	reg, err := e.svc.Register(ctx, "alice", goodPassword, "")
	wantErr(t, err, nil)
	tok, sess := login(t, e, goodPassword)
	other, _ := login(t, e, goodPassword)

	wantErr(t, e.svc.ChangePassword(ctx, sess, tok, "wrong password", newPassword, ""), domain.ErrInvalidCredentials)
	wantErr(t, e.svc.ChangePassword(ctx, sess, tok, goodPassword, "short", ""), domain.ErrInvalidInput)
	wantErr(t, e.svc.ChangePassword(ctx, sess, tok, goodPassword, newPassword, ""), nil)

	if _, err := e.svc.Authenticate(ctx, tok); err != nil {
		t.Fatalf("current session revoked: %v", err)
	}
	if _, err := e.svc.Authenticate(ctx, other); !errors.Is(err, domain.ErrUnauthorized) {
		t.Fatalf("other session survived: %v", err)
	}
	if _, err := e.svc.Login(ctx, "alice", goodPassword); !errors.Is(err, domain.ErrInvalidCredentials) {
		t.Fatalf("old password still works: %v", err)
	}
	_, after := login(t, e, newPassword)
	if !bytes.Equal(sess.DEK, after.DEK) {
		t.Fatal("DEK changed")
	}
	if _, err := e.svc.Recover(ctx, "alice", reg.RecoveryKey, goodPassword); err != nil {
		t.Fatalf("recovery key lost by a password change: %v", err)
	}
}

func TestUploadDeduplicates(t *testing.T) {
	ctx := context.Background()
	e := newDocEnv(Limits{})
	data := textData(10_000)
	up := func(sess domain.Session, name string) domain.DocumentView {
		t.Helper()
		v, err := e.svc.Upload(ctx, sess, UploadInput{Name: name, Size: -1}, bytes.NewReader(data))
		wantErr(t, err, nil)
		return v
	}
	first, second := up(aliceSession, "a.txt"), up(aliceSession, "b.txt")
	if first.Deduplicated || !second.Deduplicated || second.Name != "b.txt" {
		t.Fatalf("dedup flags: first %v, second %+v", first.Deduplicated, second)
	}
	if committed, _, _ := e.blobs.snapshot(); committed != 1 {
		t.Fatalf("%d blobs committed, want 1", committed)
	}
	us, err := e.svc.Usage(ctx, aliceSession)
	wantErr(t, err, nil)
	if us.Documents != 2 || us.StoredBytes != first.StoredSize {
		t.Fatalf("usage = %+v (one blob counted once)", us)
	}
	for _, id := range []string{first.ID, second.ID} {
		c, err := e.svc.Open(ctx, aliceSession, id, false)
		wantErr(t, err, nil)
		if !bytes.Equal(readAll(t, c), data) {
			t.Fatalf("%s: content differs", id)
		}
	}

	up(bobSession, "a.txt") // another user: own blob
	if committed, _, _ := e.blobs.snapshot(); committed != 2 {
		t.Fatalf("%d blobs committed, want 2 (dedup is per user)", committed)
	}

	wantErr(t, e.svc.Delete(ctx, aliceSession, first.ID), nil)
	c, err := e.svc.Open(ctx, aliceSession, second.ID, false)
	wantErr(t, err, nil)
	if !bytes.Equal(readAll(t, c), data) {
		t.Fatal("shared blob lost after deleting the first document")
	}
	wantErr(t, e.svc.Delete(ctx, aliceSession, second.ID), nil)
	if e.blobs.blob(first.ID) != nil {
		t.Fatal("blob kept after deleting every document")
	}
}
