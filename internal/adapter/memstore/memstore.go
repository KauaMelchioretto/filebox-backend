// Package memstore holds sessions and single-use download tickets in memory.
// Entries are keyed by the SHA-256 of their bearer token; the raw token is never stored.
package memstore

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"sync"
	"time"

	"github.com/KauaMelchioretto/filebox-backend/internal/app"
	"github.com/KauaMelchioretto/filebox-backend/internal/domain"
)

var (
	_ app.SessionStore = (*SessionStore)(nil)
	_ app.TicketStore  = (*TicketStore)(nil)
)

type key [sha256.Size]byte

func hashToken(token string) key { return sha256.Sum256([]byte(token)) }

// newToken returns a token with 32 random bytes encoded as base64url, and its store key.
func newToken() (string, key, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", key{}, fmt.Errorf("memstore: generate token: %w", err)
	}
	tok := base64.RawURLEncoding.EncodeToString(b[:])
	return tok, hashToken(tok), nil
}

func zero(b []byte) { clear(b) }

type sessionEntry struct {
	s        domain.Session
	lastSeen time.Time
}

// SessionStore implements app.SessionStore.
type SessionStore struct {
	mu    sync.Mutex
	clock app.Clock
	idle  time.Duration
	m     map[key]*sessionEntry
}

// NewSessionStore returns a store whose sessions expire after idle without use
// (and at their absolute ExpiresAt).
func NewSessionStore(clock app.Clock, idle time.Duration) *SessionStore {
	return &SessionStore{clock: clock, idle: idle, m: make(map[key]*sessionEntry)}
}

// Create stores s and returns its bearer token. The store takes ownership of s.DEK
// (it is not copied) so that Delete and Sweep can wipe it.
func (st *SessionStore) Create(s domain.Session) (string, error) {
	tok, k, err := newToken()
	if err != nil {
		return "", err
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	st.m[k] = &sessionEntry{s: s, lastSeen: st.clock.Now()}
	return tok, nil
}

func (e *sessionEntry) dead(now time.Time, idle time.Duration) bool {
	return now.After(e.s.ExpiresAt) || now.Sub(e.lastSeen) > idle
}

// Get returns a copy of the session for token and refreshes its idle timer. Unknown,
// absolutely expired and idle-expired tokens return domain.ErrUnauthorized.
//
// The returned DEK is a copy owned by the caller: revoking the session (Delete, DeleteUser,
// Sweep) wipes only the store's DEK, never one that a request is still using, and the
// caller should wipe its copy when done.
func (st *SessionStore) Get(token string) (domain.Session, error) {
	return st.lookup(hashToken(token), true)
}

// Grant binds a background operation to the same revocable session without
// retaining the bearer token, copying its key in the queue or extending idle time.
func (st *SessionStore) Grant(token string) func() (domain.Session, error) {
	k := hashToken(token)
	return func() (domain.Session, error) { return st.lookup(k, false) }
}

func (st *SessionStore) lookup(k key, refresh bool) (domain.Session, error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	e, ok := st.m[k]
	if !ok {
		return domain.Session{}, fmt.Errorf("session: %w", domain.ErrUnauthorized)
	}
	now := st.clock.Now()
	if e.dead(now, st.idle) {
		zero(e.s.DEK)
		delete(st.m, k)
		return domain.Session{}, fmt.Errorf("session expired: %w", domain.ErrUnauthorized)
	}
	if refresh {
		e.lastSeen = now
	}
	s := e.s
	s.DEK = bytes.Clone(e.s.DEK)
	return s, nil
}

// SetReauth records a fresh full authentication of the token's session.
func (st *SessionStore) SetReauth(token string, at time.Time, recovery bool) {
	k := hashToken(token)
	st.mu.Lock()
	defer st.mu.Unlock()
	if e, ok := st.m[k]; ok {
		e.s.ReauthAt = at
		if recovery {
			e.s.RecoveryAt = at
		}
	}
}

// Delete revokes the token and wipes the session's DEK. Unknown tokens are ignored.
func (st *SessionStore) Delete(token string) {
	k := hashToken(token)
	st.mu.Lock()
	defer st.mu.Unlock()
	if e, ok := st.m[k]; ok {
		zero(e.s.DEK)
		delete(st.m, k)
	}
}

// DeleteUser revokes every session of userID except the one of exceptToken ("" keeps none),
// wiping their DEKs, and returns how many it revoked.
func (st *SessionStore) DeleteUser(userID, exceptToken string) int {
	keep, hasKeep := key{}, exceptToken != ""
	if hasKeep {
		keep = hashToken(exceptToken)
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	n := 0
	for k, e := range st.m {
		if e.s.UserID != userID || (hasKeep && k == keep) {
			continue
		}
		zero(e.s.DEK)
		delete(st.m, k)
		n++
	}
	return n
}

// Sweep removes expired sessions, wiping their DEKs.
func (st *SessionStore) Sweep() {
	now := st.clock.Now()
	st.mu.Lock()
	defer st.mu.Unlock()
	for k, e := range st.m {
		if e.dead(now, st.idle) {
			zero(e.s.DEK)
			delete(st.m, k)
		}
	}
}

// TicketStore implements app.TicketStore.
type TicketStore struct {
	mu    sync.Mutex
	clock app.Clock
	m     map[key]domain.Ticket
}

// NewTicketStore returns an empty ticket store.
func NewTicketStore(clock app.Clock) *TicketStore {
	return &TicketStore{clock: clock, m: make(map[key]domain.Ticket)}
}

// Create stores t and returns its single-use ticket string. The store takes ownership
// of t.DEK (it is not copied).
func (ts *TicketStore) Create(t domain.Ticket) (string, error) {
	tok, k, err := newToken()
	if err != nil {
		return "", err
	}
	ts.mu.Lock()
	defer ts.mu.Unlock()
	ts.m[k] = t
	return tok, nil
}

// Take returns and removes the ticket. Unknown, already used and expired tickets
// return domain.ErrNotFound.
func (ts *TicketStore) Take(ticket string) (domain.Ticket, error) {
	k := hashToken(ticket)
	ts.mu.Lock()
	defer ts.mu.Unlock()
	t, ok := ts.m[k]
	if !ok {
		return domain.Ticket{}, fmt.Errorf("ticket: %w", domain.ErrNotFound)
	}
	delete(ts.m, k)
	if ts.clock.Now().After(t.ExpiresAt) {
		zero(t.DEK)
		return domain.Ticket{}, fmt.Errorf("ticket expired: %w", domain.ErrNotFound)
	}
	return t, nil
}

// DeleteUser revokes the user's unused tickets, wiping their DEKs, and returns how many.
func (ts *TicketStore) DeleteUser(userID string) int {
	return ts.deleteWhere(func(t domain.Ticket) bool { return t.UserID == userID })
}

// DeleteDocument revokes the unused tickets of one of the user's documents.
func (ts *TicketStore) DeleteDocument(userID, documentID string) int {
	return ts.deleteWhere(func(t domain.Ticket) bool {
		return t.UserID == userID && t.DocumentID == documentID
	})
}

func (ts *TicketStore) deleteWhere(match func(domain.Ticket) bool) int {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	n := 0
	for k, t := range ts.m {
		if match(t) {
			zero(t.DEK)
			delete(ts.m, k)
			n++
		}
	}
	return n
}

// Sweep removes expired tickets, wiping their DEKs.
func (ts *TicketStore) Sweep() {
	now := ts.clock.Now()
	ts.mu.Lock()
	defer ts.mu.Unlock()
	for k, t := range ts.m {
		if now.After(t.ExpiresAt) {
			zero(t.DEK)
			delete(ts.m, k)
		}
	}
}
