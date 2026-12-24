package memstore

import (
	"errors"
	"testing"
	"time"

	"github.com/KauaMelchioretto/filebox-backend/internal/domain"
)

func TestChallengeTakeOnce(t *testing.T) {
	clock := newClock()
	s := NewChallengeStore(clock, ChallengeConfig{})
	dek := []byte{7}
	token, err := s.Create(domain.Challenge{UserID: "u", Purpose: domain.ChallengeVerify, DEK: dek, ExpiresAt: clock.Now().Add(time.Minute)})
	if err != nil || s.entries[hashToken(token)] == nil {
		t.Fatal("missing hashed token", err)
	}
	if _, err := s.Take(token, domain.ChallengeEnroll); !errors.Is(err, domain.ErrChallengeExpired) {
		t.Fatal(err)
	}
	copy, err := s.Get(token, domain.ChallengeVerify)
	if err != nil {
		t.Fatal(err)
	}
	clear(copy.DEK)
	if dek[0] != 7 {
		t.Fatal("Get leaked DEK ownership")
	}
	results := make(chan error, 16)
	for range cap(results) {
		go func() {
			got, err := s.Take(token, domain.ChallengeVerify)
			if err == nil && (len(got.DEK) != 1 || &got.DEK[0] != &dek[0] || got.DEK[0] != 7) {
				err = errors.New("Take did not transfer the original DEK")
			}
			results <- err
		}()
	}
	wins := 0
	for range cap(results) {
		if err := <-results; err == nil {
			wins++
		} else if !errors.Is(err, domain.ErrChallengeExpired) {
			t.Fatal(err)
		}
	}
	if wins != 1 || s.DeleteUser("u") != 0 || dek[0] != 7 {
		t.Fatalf("wins=%d", wins)
	}
}

func TestChallengeLimitsAndWipe(t *testing.T) {
	clock := newClock()
	s := NewChallengeStore(clock, ChallengeConfig{MaxTotal: 3})
	create := func(user string) (string, []byte) {
		t.Helper()
		dek := []byte{8}
		token, err := s.Create(domain.Challenge{UserID: user, Purpose: domain.ChallengeVerify, DEK: dek, ExpiresAt: clock.Now().Add(time.Minute)})
		if err != nil {
			t.Fatal(err)
		}
		return token, dek
	}
	oldest, d1 := create("u")
	_, d2 := create("u")
	_, d3 := create("u")
	token, d4 := create("u")
	if _, err := s.Get(oldest, domain.ChallengeVerify); !errors.Is(err, domain.ErrChallengeExpired) || !allZero(d1) {
		t.Fatal("oldest challenge survived")
	}
	rejected := []byte{1}
	if _, err := s.Create(domain.Challenge{UserID: "v", DEK: rejected, ExpiresAt: clock.Now().Add(time.Minute)}); !errors.Is(err, domain.ErrTooManyAttempts) || !allZero(rejected) {
		t.Fatal("global limit", err)
	}
	for range 4 {
		s.Fail(token)
	}
	got, err := s.Get(token, domain.ChallengeVerify)
	if err != nil {
		t.Fatal(err)
	}
	s.Fail(token)
	if !allZero(d4) || allZero(got.DEK) || s.DeleteUser("u") != 2 || !allZero(d2) || !allZero(d3) {
		t.Fatal("incorrect wipe or eviction")
	}
	token, d5 := create("v")
	_, d6 := create("u")
	clock.Advance(time.Minute)
	if _, err := s.Take(token, domain.ChallengeVerify); !errors.Is(err, domain.ErrChallengeExpired) || !allZero(d5) {
		t.Fatal(err)
	}
	s.Sweep()
	if !allZero(d6) || len(s.entries) != 0 {
		t.Fatal("sweep retained a challenge")
	}
	s = NewChallengeStore(clock, ChallengeConfig{MaxAttempts: 1, MaxPerUser: 1})
	_, first := create("v")
	last, second := create("v")
	s.Fail(last)
	if !allZero(first) || !allZero(second) {
		t.Fatal("custom limits ignored")
	}
}

func TestEnrollmentReplacementIsolationAndExpiry(t *testing.T) {
	clock := newClock()
	s := NewEnrollmentStore(clock, EnrollmentConfig{MaxTotal: 1, MaxAttempts: 2})
	put := func(user, id string, want error) []byte {
		t.Helper()
		secret := []byte{9}
		err := s.Put(domain.MFAEnrollment{UserID: user, ID: id, Secret: secret, Replaces: "factor", ExpiresAt: clock.Now().Add(time.Minute)})
		if !errors.Is(err, want) {
			t.Fatalf("Put: %v, want %v", err, want)
		}
		return secret
	}
	old := put("u", "first", nil)
	second := put("u", "second", nil)
	if !allZero(old) || !allZero(put("v", "third", domain.ErrTooManyAttempts)) {
		t.Fatal("discarded secrets retained")
	}
	if e := s.byUser["u"]; e.id != hashToken("second") || e.enrollment.ID != "" {
		t.Fatal("stored raw enrollment id")
	}
	if _, err := s.Get("v", "second"); !errors.Is(err, domain.ErrChallengeExpired) {
		t.Fatal(err)
	}
	if _, err := s.Get("u", "first"); !errors.Is(err, domain.ErrChallengeExpired) {
		t.Fatal(err)
	}
	s.Fail("u", "first")
	s.Fail("u", "second")
	got, err := s.Get("u", "second")
	if err != nil || got.ID != "second" || got.Replaces != "factor" {
		t.Fatal("lost enrollment", err)
	}
	s.Fail("u", "second")
	if !allZero(second) || allZero(got.Secret) {
		t.Fatal("wrong secret ownership")
	}
	third := put("u", "third", nil)
	clock.Advance(time.Minute)
	if _, err := s.Get("u", "third"); !errors.Is(err, domain.ErrChallengeExpired) || !allZero(third) {
		t.Fatal(err)
	}
	fourth := put("u", "fourth", nil)
	if s.DeleteUser("v") != 0 || s.DeleteUser("u") != 1 || !allZero(fourth) {
		t.Fatal("DeleteUser")
	}
	fifth := put("u", "fifth", nil)
	clock.Advance(time.Minute)
	sixth := put("v", "sixth", nil)
	clock.Advance(time.Minute)
	s.Sweep()
	if !allZero(fifth) || !allZero(sixth) || len(s.byUser) != 0 {
		t.Fatal("expired enrollment retained")
	}
}
