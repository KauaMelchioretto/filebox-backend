package memstore

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/KauaMelchioretto/filebox-backend/internal/domain"
)

func TestSessionStoreDeleteUser(t *testing.T) {
	c := newClock()
	newSession := func(userID string) domain.Session {
		return domain.Session{UserID: userID, DEK: bytes.Repeat([]byte{7}, 32), ExpiresAt: c.Now().Add(time.Hour)}
	}
	cases := []struct {
		name      string
		keepFirst bool
		wantN     int
	}{
		{name: "keep none", keepFirst: false, wantN: 3},
		{name: "keep current", keepFirst: true, wantN: 2},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st := NewSessionStore(c, time.Hour)
			var toks []string
			var deks [][]byte
			for range 3 {
				s := newSession("alice")
				tok, err := st.Create(s)
				if err != nil {
					t.Fatal(err)
				}
				toks = append(toks, tok)
				deks = append(deks, s.DEK)
			}
			bob, err := st.Create(newSession("bob"))
			if err != nil {
				t.Fatal(err)
			}
			except := ""
			if tc.keepFirst {
				except = toks[0]
			}

			if n := st.DeleteUser("alice", except); n != tc.wantN {
				t.Fatalf("revoked %d sessions, want %d", n, tc.wantN)
			}
			for i, tok := range toks {
				_, err := st.Get(tok)
				kept := tc.keepFirst && i == 0
				switch {
				case kept && err != nil:
					t.Fatalf("kept session %d: %v", i, err)
				case !kept && !errors.Is(err, domain.ErrUnauthorized):
					t.Fatalf("session %d: error = %v, want ErrUnauthorized", i, err)
				case !kept && !allZero(deks[i]):
					t.Fatalf("session %d: DEK not wiped", i)
				}
			}
			if _, err := st.Get(bob); err != nil {
				t.Fatalf("another user's session was revoked: %v", err)
			}
		})
	}
}
