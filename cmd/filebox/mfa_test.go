package main

import (
	"context"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/KauaMelchioretto/filebox-backend/internal/app"
	"github.com/KauaMelchioretto/filebox-backend/internal/domain"
)

var testMFAKey = base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))

func TestMFAConfigFromEnv(t *testing.T) {
	keysFile := filepath.Join(t.TempDir(), "keys")
	if err := os.WriteFile(keysFile, []byte("1:"+testMFAKey+"\n2:"+testMFAKey+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	const enrollment, admin, keys, file = "FILEBOX_MFA_ENROLLMENT", "FILEBOX_MFA_REQUIRE_ADMIN", "FILEBOX_MFA_KEYS", "FILEBOX_MFA_KEYS_FILE"
	cases := []struct {
		name     string
		env      map[string]string
		wantKeys int
		wantErr  string
	}{
		{name: "nothing set"},
		{name: "everything off", env: map[string]string{enrollment: "off", admin: "off"}},
		{name: "key without policy", env: map[string]string{keys: "1:" + testMFAKey}, wantKeys: 1},
		{name: "enrollment with a key", env: map[string]string{enrollment: "on", keys: "1:" + testMFAKey}, wantKeys: 1},
		{name: "keys file", env: map[string]string{enrollment: "on", file: keysFile}, wantKeys: 2},
		{name: "not on or off", env: map[string]string{enrollment: "true"}, wantErr: enrollment},
		{name: "enrollment without key", env: map[string]string{enrollment: "on"}, wantErr: keys},
		{name: "reminders without key", env: map[string]string{"FILEBOX_MFA_REMINDERS": "on"}, wantErr: keys},
		{name: "admin without key", env: map[string]string{admin: "on"}, wantErr: keys},
		{name: "new accounts without key", env: map[string]string{"FILEBOX_MFA_REQUIRE_NEW_ACCOUNTS": "on"}, wantErr: keys},
		{name: "both sources", env: map[string]string{keys: "1:" + testMFAKey, file: keysFile}, wantErr: "only one"},
		{name: "missing file", env: map[string]string{file: keysFile + ".none"}, wantErr: file},
		{name: "malformed key", env: map[string]string{keys: "1:c2hvcnQ="}, wantErr: keys},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for _, name := range []string{enrollment, admin, keys, file, "FILEBOX_MFA_REMINDERS", "FILEBOX_MFA_REQUIRE_NEW_ACCOUNTS"} {
				t.Setenv(name, tc.env[name])
			}
			c, err := mfaConfigFromEnv()
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) || strings.Contains(err.Error(), testMFAKey) {
					t.Fatalf("error = %v, want one about %s", err, tc.wantErr)
				}
				return
			}
			if err != nil || len(c.keys) != tc.wantKeys || c.enrollment != (tc.env[enrollment] == "on") {
				t.Fatalf("config = %+v, %v", c, err)
			}
		})
	}
}

// policyStore implements the parts of the repositories applyMFAPolicy uses.
type policyStore struct {
	app.MFARepository
	app.UserRepository
	list    []domain.User
	factors map[string]bool
	cutoff  time.Time
}

func (s *policyStore) List(context.Context) ([]domain.User, error) { return s.list, nil }

func (s *policyStore) Factor(_ context.Context, id string) (domain.MFAFactor, error) {
	if s.factors[id] {
		return domain.MFAFactor{UserID: id}, nil
	}
	return domain.MFAFactor{}, domain.ErrNotFound
}

func (s *policyStore) SignupCutoff(context.Context) (time.Time, bool, error) {
	return s.cutoff, !s.cutoff.IsZero(), nil
}

func (s *policyStore) StartSignupCutoff(_ context.Context, at time.Time) (bool, error) {
	if !s.cutoff.IsZero() {
		return false, nil
	}
	s.cutoff = at
	return true, nil
}

func TestApplyMFAPolicy(t *testing.T) {
	ctx := context.Background()
	at := time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC)
	apply := func(s *policyStore, c mfaConfig, now time.Time, wantStarted, wantErr bool) {
		t.Helper()
		started, err := applyMFAPolicy(ctx, c, s, s, now)
		if started != wantStarted || (err != nil) != wantErr {
			t.Fatalf("started %v, error %v; want %v, error %v", started, err, wantStarted, wantErr)
		}
	}

	s := &policyStore{}
	apply(s, mfaConfig{enrollment: true}, at, false, false)
	apply(s, mfaConfig{requireNewAccounts: true}, at, false, true) // nobody could comply
	if !s.cutoff.IsZero() {
		t.Fatal("a refused start set the cutoff")
	}
	apply(s, mfaConfig{requireNewAccounts: true, enrollment: true}, at, true, false)
	apply(s, mfaConfig{requireNewAccounts: true, enrollment: true}, at.Add(time.Hour), false, false)
	apply(s, mfaConfig{requireNewAccounts: true}, at, false, false) // in force: enrollment may pause
	apply(s, mfaConfig{}, at, false, false)
	if !s.cutoff.Equal(at) {
		t.Fatalf("cutoff moved to %v", s.cutoff)
	}

	admins := &policyStore{
		list: []domain.User{
			{ID: "user", Role: domain.RoleUser},
			{ID: "gone", Role: domain.RoleAdmin, Status: domain.UserInactive},
			{ID: "root", Role: domain.RoleAdmin},
		},
		factors: map[string]bool{"user": true, "gone": true},
	}
	apply(admins, mfaConfig{requireAdmin: true, enrollment: true}, at, false, false)
	apply(admins, mfaConfig{requireAdmin: true}, at, false, true)
	admins.factors["root"] = true
	apply(admins, mfaConfig{requireAdmin: true}, at, false, false)
}
