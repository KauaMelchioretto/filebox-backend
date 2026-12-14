package app

import (
	"bytes"
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/KauaMelchioretto/filebox-backend/internal/domain"
)

var adminSession = domain.Session{UserID: "user-admin", Nickname: "root", Role: domain.RoleAdmin}

func newAdminEnv() (*authEnv, *fakeInvites, *AdminService) {
	e := newAuthEnv()
	e.svc.Config.Registration = RegistrationInvite
	inv := newFakeInvites()
	e.users.invites = inv
	admin := &AdminService{Users: e.users, Invites: inv, Docs: newFakeDocs(), Clock: e.clock}
	return e, inv, admin
}

func TestRegisterWithInvite(t *testing.T) {
	ctx := context.Background()
	tests := []struct {
		name  string
		mode  RegistrationMode
		code  func(t *testing.T, a *AdminService, e *authEnv) string
		want  error
		taken bool // register "alice" first (open path) to hit a duplicate nickname
	}{
		{name: "open mode ignores the code", mode: RegistrationOpen, code: func(*testing.T, *AdminService, *authEnv) string { return "" }},
		{name: "missing code", mode: RegistrationInvite, code: func(*testing.T, *AdminService, *authEnv) string { return "" }, want: domain.ErrInvalidInvite},
		{name: "malformed code", mode: "", code: func(*testing.T, *AdminService, *authEnv) string { return "not-a-code" }, want: domain.ErrInvalidInvite},
		{name: "unknown code", mode: RegistrationInvite, code: func(*testing.T, *AdminService, *authEnv) string {
			c, _ := domain.NewInviteCode()
			return c
		}, want: domain.ErrInvalidInvite},
		{name: "valid code, lower case", mode: RegistrationInvite, code: func(t *testing.T, a *AdminService, _ *authEnv) string {
			return lower(mustInvite(t, a, time.Hour).Code)
		}},
		{name: "expired code", mode: RegistrationInvite, code: func(t *testing.T, a *AdminService, e *authEnv) string {
			c := mustInvite(t, a, time.Hour).Code
			e.clock.Advance(time.Hour)
			return c
		}, want: domain.ErrInvalidInvite},
		{name: "revoked code", mode: RegistrationInvite, code: func(t *testing.T, a *AdminService, _ *authEnv) string {
			ci := mustInvite(t, a, time.Hour)
			wantErr(t, a.RevokeInvite(ctx, adminSession, ci.Invite.ID), nil)
			return ci.Code
		}, want: domain.ErrInvalidInvite},
		{name: "duplicate nickname leaves invite unused", mode: RegistrationInvite, taken: true, code: func(t *testing.T, a *AdminService, _ *authEnv) string {
			return mustInvite(t, a, time.Hour).Code
		}, want: domain.ErrNicknameTaken},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			e, inv, admin := newAdminEnv()
			e.svc.Config.Registration = tc.mode
			if tc.taken {
				wantErr(t, e.users.Create(ctx, domain.User{ID: domain.NewID(), Nickname: "alice"}), nil)
			}
			u, err := e.svc.Register(ctx, "alice", goodPassword, tc.code(t, admin, e))
			wantErr(t, err, tc.want)
			if tc.want == nil && u.Role != domain.RoleUser {
				t.Fatalf("role = %q, want user", u.Role)
			}
			for _, i := range inv.m {
				used := !i.UsedAt.IsZero()
				if used != (tc.want == nil) {
					t.Fatalf("invite used = %v after err %v", used, err)
				}
			}
		})
	}
}

func TestInviteSingleUse(t *testing.T) {
	ctx := context.Background()
	e, _, admin := newAdminEnv()
	code := mustInvite(t, admin, time.Hour).Code
	_, err := e.svc.Register(ctx, "alice", goodPassword, code)
	wantErr(t, err, nil)
	_, err = e.svc.Register(ctx, "bob", goodPassword, code)
	wantErr(t, err, domain.ErrInvalidInvite)
}

func TestEnsureAdmin(t *testing.T) {
	ctx := context.Background()
	t.Run("creates once", func(t *testing.T) {
		e := newAuthEnv()
		for i := 0; i < 2; i++ {
			wantErr(t, e.svc.EnsureAdmin(ctx, "root", goodPassword), nil)
		}
		u, err := e.users.GetByNickname(ctx, "root")
		wantErr(t, err, nil)
		if u.Role != domain.RoleAdmin || u.PasswordHash != "hash:"+goodPassword {
			t.Fatalf("admin = %+v", u)
		}
		if hashes, _ := e.hasher.counts(); hashes != 1 {
			t.Fatalf("hashed %d times, want 1", hashes)
		}
		res, err := e.svc.Login(ctx, "root", goodPassword)
		wantErr(t, err, nil)
		sess, err := e.svc.Authenticate(ctx, res.Token)
		wantErr(t, err, nil)
		if sess.Role != domain.RoleAdmin {
			t.Fatalf("session role = %q", sess.Role)
		}
	})
	t.Run("promotes an existing user and keeps its password", func(t *testing.T) {
		e := newAuthEnv()
		_, err := e.svc.Register(ctx, "root", goodPassword, "")
		wantErr(t, err, nil)
		wantErr(t, e.svc.EnsureAdmin(ctx, "ROOT", "another password"), nil)
		u, _ := e.users.GetByNickname(ctx, "root")
		if u.Role != domain.RoleAdmin || u.PasswordHash != "hash:"+goodPassword {
			t.Fatalf("user = %+v", u)
		}
	})
	t.Run("invalid credentials", func(t *testing.T) {
		wantErr(t, newAuthEnv().svc.EnsureAdmin(ctx, "x", "short"), domain.ErrInvalidInput)
	})
	t.Run("login of a normal user has role user", func(t *testing.T) {
		e := newAuthEnv()
		_, _ = e.svc.Register(ctx, "alice", goodPassword, "")
		res, err := e.svc.Login(ctx, "alice", goodPassword)
		wantErr(t, err, nil)
		sess, _ := e.svc.Authenticate(ctx, res.Token)
		if sess.Role != domain.RoleUser {
			t.Fatalf("role = %q", sess.Role)
		}
	})
}

func TestAdminServiceForbidden(t *testing.T) {
	ctx := context.Background()
	_, _, a := newAdminEnv()
	user := domain.Session{UserID: "u", Role: domain.RoleUser}
	calls := map[string]func(domain.Session) error{
		"CreateInvite": func(s domain.Session) error { _, err := a.CreateInvite(ctx, s, time.Hour); return err },
		"ListInvites":  func(s domain.Session) error { _, err := a.ListInvites(ctx, s); return err },
		"RevokeInvite": func(s domain.Session) error { return a.RevokeInvite(ctx, s, domain.NewID()) },
		"ListUsers":    func(s domain.Session) error { _, err := a.ListUsers(ctx, s); return err },
		"SetUserQuota": func(s domain.Session) error { _, err := a.SetUserQuota(ctx, s, domain.NewID(), nil); return err },
	}
	for name, call := range calls {
		t.Run(name, func(t *testing.T) {
			wantErr(t, call(user), domain.ErrForbidden)
			wantErr(t, call(domain.Session{UserID: "u"}), domain.ErrForbidden)
		})
	}
}

func TestAdminServiceErrors(t *testing.T) {
	ctx := context.Background()
	_, _, a := newAdminEnv()
	for _, ttl := range []time.Duration{0, 59 * time.Minute, 721 * time.Hour} {
		_, err := a.CreateInvite(ctx, adminSession, ttl)
		wantErr(t, err, domain.ErrInvalidInput)
	}
	wantErr(t, a.RevokeInvite(ctx, adminSession, domain.NewID()), domain.ErrNotFound)
	wantErr(t, a.RevokeInvite(ctx, adminSession, "bad"), domain.ErrNotFound)
	_, err := a.SetUserQuota(ctx, adminSession, domain.NewID(), intPtr(-1))
	wantErr(t, err, domain.ErrInvalidInput)
	_, err = a.SetUserQuota(ctx, adminSession, domain.NewID(), intPtr(3))
	wantErr(t, err, domain.ErrNotFound)
}

func TestCreateInviteStoresOnlyHash(t *testing.T) {
	_, inv, a := newAdminEnv()
	ci := mustInvite(t, a, 72*time.Hour)
	if len(ci.Code) != 26 {
		t.Fatalf("code %q: want 26 base32 characters", ci.Code)
	}
	stored := inv.m[ci.Invite.ID]
	if !bytes.Equal(stored.CodeHash, domain.HashInviteCode(ci.Code)) || bytes.Contains(stored.CodeHash, []byte(ci.Code)) {
		t.Fatalf("stored hash %x", stored.CodeHash)
	}
	if !stored.ExpiresAt.Equal(stored.CreatedAt.Add(72*time.Hour)) || stored.CreatedBy != adminSession.UserID {
		t.Fatalf("invite = %+v", stored)
	}
}

func TestDocumentLimit(t *testing.T) {
	ctx := context.Background()
	tests := []struct {
		name     string
		role     domain.Role
		max      *int
		def      int
		existing int
		want     error
	}{
		{name: "default 10, 9 stored", def: 10, existing: 9},
		{name: "default 10, 10 stored", def: 10, existing: 10, want: domain.ErrQuotaExceeded},
		{name: "custom 2, 1 stored", max: intPtr(2), def: 10, existing: 1},
		{name: "custom 2, 2 stored", max: intPtr(2), def: 10, existing: 2, want: domain.ErrQuotaExceeded},
		{name: "custom above default", max: intPtr(20), def: 10, existing: 15},
		{name: "zero allows none", max: intPtr(0), def: 10, existing: 0, want: domain.ErrQuotaExceeded},
		{name: "admin unlimited", role: domain.RoleAdmin, max: intPtr(0), def: 1, existing: 50},
		{name: "negative default unlimited", def: -1, existing: 50},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			e := newDocEnv(Limits{DefaultMaxDocuments: tc.def})
			users := newFakeUsers()
			wantErr(t, users.Create(ctx, domain.User{ID: aliceSession.UserID, Nickname: "alice", Role: tc.role, MaxDocuments: tc.max}), nil)
			e.svc.Users = users
			for i := range tc.existing {
				e.docs.m[fmt.Sprint("d", i)] = domain.Document{ID: fmt.Sprint("d", i), OwnerID: aliceSession.UserID}
			}
			up := &UploadService{Documents: e.svc, Clock: e.clock}
			st, err := up.Create(ctx, aliceSession, UploadInput{Name: "b.txt", Size: -1})
			wantErr(t, err, tc.want)
			if err == nil {
				wantErr(t, up.Abort(ctx, aliceSession, st.ID), nil)
			}

			_, err = e.svc.Upload(ctx, aliceSession, UploadInput{Name: "a.txt", Size: -1}, bytes.NewReader([]byte("hi")))
			wantErr(t, err, tc.want)
		})
	}
}

func TestSetUserQuotaAppliesAtOnce(t *testing.T) {
	ctx := context.Background()
	alice := aliceSession
	alice.UserID = domain.NewID()
	e := newDocEnv(Limits{DefaultMaxDocuments: 1})
	users := newFakeUsers()
	wantErr(t, users.Create(ctx, domain.User{ID: alice.UserID, Nickname: "alice"}), nil)
	e.svc.Users = users
	a := &AdminService{Users: users, Invites: newFakeInvites(), Docs: e.docs, Clock: e.clock}
	upload := func() error {
		_, err := e.svc.Upload(ctx, alice, UploadInput{Name: "a.txt", Size: -1}, bytes.NewReader([]byte("hi")))
		return err
	}
	wantErr(t, upload(), nil)
	wantErr(t, upload(), domain.ErrQuotaExceeded)

	sum, err := a.SetUserQuota(ctx, adminSession, alice.UserID, intPtr(2))
	wantErr(t, err, nil)
	if sum.User.MaxDocuments == nil || *sum.User.MaxDocuments != 2 || sum.Documents != 1 || sum.User.Role != domain.RoleUser {
		t.Fatalf("summary = %+v", sum)
	}
	wantErr(t, upload(), nil)
	wantErr(t, upload(), domain.ErrQuotaExceeded)

	sum, err = a.SetUserQuota(ctx, adminSession, alice.UserID, nil) // back to the default of 1
	wantErr(t, err, nil)
	if sum.User.MaxDocuments != nil {
		t.Fatalf("max documents = %v, want nil", *sum.User.MaxDocuments)
	}
	limit, unlimited, err := e.svc.DocumentLimit(ctx, alice)
	if err != nil || unlimited || limit != 1 {
		t.Fatalf("DocumentLimit = %d, %v, %v", limit, unlimited, err)
	}
	list, err := a.ListUsers(ctx, adminSession)
	wantErr(t, err, nil)
	if len(list) != 1 || list[0].Documents != 2 {
		t.Fatalf("ListUsers = %+v", list)
	}
}

func mustInvite(t *testing.T, a *AdminService, ttl time.Duration) CreatedInvite {
	t.Helper()
	ci, err := a.CreateInvite(context.Background(), adminSession, ttl)
	wantErr(t, err, nil)
	return ci
}

func lower(s string) string { return string(bytes.ToLower([]byte(s))) }
