package memstore

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/KauaMelchioretto/filebox-backend/internal/domain"
)

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newClock() *fakeClock { return &fakeClock{t: time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)} }

func (c *fakeClock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func allZero(b []byte) bool {
	for _, x := range b {
		if x != 0 {
			return false
		}
	}
	return true
}

func TestGrantDoesNotExtendSession(t *testing.T) {
	for _, revoke := range []bool{false, true} {
		c := newClock()
		st := NewSessionStore(c, time.Minute)
		token, err := st.Create(domain.Session{UserID: "a", DEK: []byte{42}, ExpiresAt: c.Now().Add(time.Hour)})
		if err != nil {
			t.Fatal(err)
		}
		grant := st.Grant(token)
		c.Advance(40 * time.Second)
		sess, err := grant()
		if err != nil || sess.DEK[0] != 42 {
			t.Fatal(err)
		}
		if revoke {
			st.DeleteUser("a", "")
		} else {
			c.Advance(30 * time.Second)
		}
		if _, err := grant(); !errors.Is(err, domain.ErrUnauthorized) {
			t.Fatal(err)
		}
		if sess.DEK[0] != 42 {
			t.Fatal("grant did not own its DEK copy")
		}
	}
}

func TestSessionStore(t *testing.T) {
	const idle = 10 * time.Minute
	tests := []struct {
		name    string
		run     func(c *fakeClock, st *SessionStore, tok string)
		wantErr error
	}{
		{"fresh", func(c *fakeClock, st *SessionStore, tok string) {}, nil},
		{"within idle", func(c *fakeClock, st *SessionStore, tok string) { c.Advance(idle) }, nil},
		{"idle expired", func(c *fakeClock, st *SessionStore, tok string) { c.Advance(idle + time.Second) }, domain.ErrUnauthorized},
		{"absolute expired", func(c *fakeClock, st *SessionStore, tok string) {
			// keep session active but cross ExpiresAt (1h)
			for range 6 {
				c.Advance(9 * time.Minute)
				if _, err := st.Get(tok); err != nil {
					panic(err)
				}
			}
			c.Advance(9 * time.Minute) // 63 min: idle is fine, absolute expiry passed

		}, domain.ErrUnauthorized},
		{"deleted", func(c *fakeClock, st *SessionStore, tok string) { st.Delete(tok) }, domain.ErrUnauthorized},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := newClock()
			st := NewSessionStore(c, idle)
			dek := bytes.Repeat([]byte{7}, 32)
			tok, err := st.Create(domain.Session{
				UserID: "u1", Nickname: "alice", DEK: dek,
				CreatedAt: c.Now(), ExpiresAt: c.Now().Add(time.Hour),
			})
			if err != nil {
				t.Fatal(err)
			}
			tt.run(c, st, tok)
			got, err := st.Get(tok)
			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("err = %v, want %v", err, tt.wantErr)
				}
				if !allZero(dek) {
					t.Fatal("DEK must be wiped when the session is gone")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got.UserID != "u1" || got.Nickname != "alice" || !bytes.Equal(got.DEK, bytes.Repeat([]byte{7}, 32)) {
				t.Fatalf("bad session: %+v", got)
			}
		})
	}
}

func TestSessionUnknownAndRefresh(t *testing.T) {
	c := newClock()
	st := NewSessionStore(c, 10*time.Minute)
	if _, err := st.Get("nope"); !errors.Is(err, domain.ErrUnauthorized) {
		t.Fatalf("unknown: %v", err)
	}
	st.Delete("nope") // must not panic
	tok, _ := st.Create(domain.Session{UserID: "u", DEK: []byte{1}, ExpiresAt: c.Now().Add(24 * time.Hour)})
	for range 5 { // total 40m > idle, but each Get refreshes
		c.Advance(8 * time.Minute)
		if _, err := st.Get(tok); err != nil {
			t.Fatalf("refresh failed: %v", err)
		}
	}
}

func TestTokenFormatAndHashedKeys(t *testing.T) {
	c := newClock()
	st := NewSessionStore(c, time.Hour)
	ts := NewTicketStore(c)
	seen := map[string]bool{}
	for range 50 {
		tok, err := st.Create(domain.Session{ExpiresAt: c.Now().Add(time.Hour)})
		if err != nil {
			t.Fatal(err)
		}
		raw, err := base64.RawURLEncoding.DecodeString(tok)
		if err != nil || len(raw) != 32 {
			t.Fatalf("token %q: len %d err %v", tok, len(raw), err)
		}
		if seen[tok] {
			t.Fatal("duplicate token")
		}
		seen[tok] = true
		sum := sha256.Sum256([]byte(tok))
		st.mu.Lock()
		_, hashed := st.m[sum]
		st.mu.Unlock()
		if !hashed {
			t.Fatal("session not keyed by SHA-256 of token")
		}
	}
	tt, _ := ts.Create(domain.Ticket{ExpiresAt: c.Now().Add(time.Minute)})
	sum := sha256.Sum256([]byte(tt))
	ts.mu.Lock()
	_, hashed := ts.m[sum]
	ts.mu.Unlock()
	if !hashed {
		t.Fatal("ticket not keyed by SHA-256")
	}
}

func TestSessionSweep(t *testing.T) {
	c := newClock()
	st := NewSessionStore(c, 10*time.Minute)
	dekOld, dekLive := []byte{1, 1, 1}, []byte{2, 2, 2}
	old, _ := st.Create(domain.Session{UserID: "old", DEK: dekOld, ExpiresAt: c.Now().Add(time.Hour)})
	c.Advance(8 * time.Minute)
	live, _ := st.Create(domain.Session{UserID: "live", DEK: dekLive, ExpiresAt: c.Now().Add(time.Hour)})
	c.Advance(5 * time.Minute) // old idle 13m, live idle 5m
	st.Sweep()
	if !allZero(dekOld) {
		t.Fatal("swept DEK must be zeroed")
	}
	if allZero(dekLive) {
		t.Fatal("live DEK must be intact")
	}
	st.mu.Lock()
	n := len(st.m)
	st.mu.Unlock()
	if n != 1 {
		t.Fatalf("len = %d, want 1", n)
	}
	if _, err := st.Get(old); !errors.Is(err, domain.ErrUnauthorized) {
		t.Fatalf("old: %v", err)
	}
	if _, err := st.Get(live); err != nil {
		t.Fatalf("live: %v", err)
	}
}

func TestTicketStore(t *testing.T) {
	c := newClock()
	ts := NewTicketStore(c)
	mk := func(ttl time.Duration) (string, []byte) {
		dek := []byte{9, 9, 9}
		tok, err := ts.Create(domain.Ticket{UserID: "u", DocumentID: "d", DEK: dek, ExpiresAt: c.Now().Add(ttl)})
		if err != nil {
			t.Fatal(err)
		}
		return tok, dek
	}

	t.Run("single use", func(t *testing.T) {
		tok, _ := mk(time.Minute)
		got, err := ts.Take(tok)
		if err != nil || got.UserID != "u" || got.DocumentID != "d" || !bytes.Equal(got.DEK, []byte{9, 9, 9}) {
			t.Fatalf("Take = %+v, %v", got, err)
		}
		if _, err := ts.Take(tok); !errors.Is(err, domain.ErrNotFound) {
			t.Fatalf("second Take: %v", err)
		}
	})
	t.Run("unknown", func(t *testing.T) {
		if _, err := ts.Take("nope"); !errors.Is(err, domain.ErrNotFound) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("expired", func(t *testing.T) {
		tok, dek := mk(time.Minute)
		c.Advance(2 * time.Minute)
		if _, err := ts.Take(tok); !errors.Is(err, domain.ErrNotFound) {
			t.Fatalf("err = %v", err)
		}
		if !allZero(dek) {
			t.Fatal("expired DEK must be zeroed")
		}
	})
	t.Run("sweep", func(t *testing.T) {
		_, dekOld := mk(time.Minute)
		liveTok, dekLive := mk(time.Hour)
		c.Advance(2 * time.Minute)
		ts.Sweep()
		if !allZero(dekOld) || allZero(dekLive) {
			t.Fatal("sweep must zero only expired DEKs")
		}
		ts.mu.Lock()
		n := len(ts.m)
		ts.mu.Unlock()
		if n != 1 {
			t.Fatalf("len = %d", n)
		}
		if _, err := ts.Take(liveTok); err != nil {
			t.Fatal(err)
		}
	})
}

func TestSessionDeleteWipesDEK(t *testing.T) {
	c := newClock()
	st := NewSessionStore(c, time.Hour)
	dek := []byte{5, 5, 5, 5}
	tok, _ := st.Create(domain.Session{DEK: dek, ExpiresAt: c.Now().Add(time.Hour)})
	got, _ := st.Get(tok)
	st.Delete(tok)
	if !allZero(dek) {
		t.Fatal("DEK must be zeroed on Delete")
	}
	// Regression: Get used to return the stored slice, so revoking a session zeroed the
	// DEK of requests still running with it (a data race that could seal data with a zero key).
	if !bytes.Equal(got.DEK, []byte{5, 5, 5, 5}) {
		t.Fatal("a DEK returned by Get must survive revocation of the session")
	}
}

func TestSessionGetReturnsIndependentDEK(t *testing.T) {
	t.Parallel()
	revocations := []struct {
		name   string
		revoke func(st *SessionStore, tok string)
	}{
		{"delete", func(st *SessionStore, tok string) { st.Delete(tok) }},
		{"delete user", func(st *SessionStore, _ string) { st.DeleteUser("u", "") }},
	}
	for _, tc := range revocations {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c := newClock()
			st := NewSessionStore(c, time.Hour)
			want := bytes.Repeat([]byte{3}, 32)
			tok, err := st.Create(domain.Session{UserID: "u", DEK: bytes.Clone(want), ExpiresAt: c.Now().Add(time.Hour)})
			if err != nil {
				t.Fatal(err)
			}
			got, err := st.Get(tok)
			if err != nil {
				t.Fatal(err)
			}
			clear(got.DEK) // a caller wiping its copy must not affect the store
			again, err := st.Get(tok)
			if err != nil || !bytes.Equal(again.DEK, want) {
				t.Fatalf("stored DEK changed by the caller's copy: %v, %v", again.DEK, err)
			}

			// Revoking while a "request" still reads its copy: no data race, copy intact.
			done := make(chan struct{})
			go func() {
				defer close(done)
				tc.revoke(st, tok)
			}()
			sum := 0
			for _, b := range again.DEK {
				sum += int(b)
			}
			<-done
			if sum != 3*32 || !bytes.Equal(again.DEK, want) {
				t.Fatal("revocation wiped a DEK handed out by Get")
			}
		})
	}
}

func TestConcurrentStress(t *testing.T) {
	c := newClock()
	st := NewSessionStore(c, time.Hour)
	ts := NewTicketStore(c)
	var wg sync.WaitGroup
	for g := range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range 200 {
				tok, err := st.Create(domain.Session{UserID: "u", DEK: make([]byte, 32), ExpiresAt: c.Now().Add(time.Hour)})
				if err != nil {
					t.Error(err)
					return
				}
				if _, err := st.Get(tok); err != nil {
					t.Error(err)
				}
				tk, _ := ts.Create(domain.Ticket{DEK: make([]byte, 32), ExpiresAt: c.Now().Add(time.Hour)})
				if _, err := ts.Take(tk); err != nil {
					t.Error(err)
				}
				if i%10 == 0 {
					st.Sweep()
					ts.Sweep()
					c.Advance(time.Millisecond)
				}
				if (g+i)%2 == 0 {
					st.Delete(tok)
				}
			}
		}()
	}
	wg.Wait()
}
