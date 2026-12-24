package memstore

import (
	"bytes"
	"sync"
	"time"

	"github.com/KauaMelchioretto/filebox-backend/internal/app"
	"github.com/KauaMelchioretto/filebox-backend/internal/domain"
)

var (
	_ app.ChallengeStore  = (*ChallengeStore)(nil)
	_ app.EnrollmentStore = (*EnrollmentStore)(nil)
)

const (
	defaultAttempts = 5
	defaultTotal    = 1000
	defaultPerUser  = 3
)

type ChallengeConfig struct {
	MaxAttempts int
	MaxPerUser  int
	MaxTotal    int
}

type challengeEntry struct {
	challenge domain.Challenge
	attempts  int
	order     uint64
}

type ChallengeStore struct {
	mu      sync.Mutex
	clock   app.Clock
	cfg     ChallengeConfig
	next    uint64
	entries map[key]*challengeEntry
}

func NewChallengeStore(clock app.Clock, cfg ChallengeConfig) *ChallengeStore {
	if cfg.MaxAttempts <= 0 {
		cfg.MaxAttempts = defaultAttempts
	}
	if cfg.MaxPerUser <= 0 {
		cfg.MaxPerUser = defaultPerUser
	}
	if cfg.MaxTotal <= 0 {
		cfg.MaxTotal = defaultTotal
	}
	return &ChallengeStore{clock: clock, cfg: cfg, entries: make(map[key]*challengeEntry)}
}

func (s *ChallengeStore) Create(c domain.Challenge) (string, error) {
	token, k, err := newToken()
	if err != nil {
		zero(c.DEK)
		return "", err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.clock.Now()
	if !now.Before(c.ExpiresAt) {
		zero(c.DEK)
		return "", domain.ErrChallengeExpired
	}
	var oldest key
	count := 0
	for id, e := range s.entries {
		if !now.Before(e.challenge.ExpiresAt) {
			s.drop(id)
			continue
		}
		if e.challenge.UserID != c.UserID {
			continue
		}
		if count == 0 || e.order < s.entries[oldest].order {
			oldest = id
		}
		count++
	}
	if count >= s.cfg.MaxPerUser {
		s.drop(oldest)
	}
	if len(s.entries) >= s.cfg.MaxTotal {
		zero(c.DEK)
		return "", domain.ErrTooManyAttempts
	}
	s.next++
	s.entries[k] = &challengeEntry{challenge: c, order: s.next}
	return token, nil
}

func (s *ChallengeStore) Get(token string, purpose domain.ChallengePurpose) (domain.Challenge, error) {
	return s.lookup(hashToken(token), purpose, false)
}

func (s *ChallengeStore) Take(token string, purpose domain.ChallengePurpose) (domain.Challenge, error) {
	return s.lookup(hashToken(token), purpose, true)
}

func (s *ChallengeStore) lookup(k key, purpose domain.ChallengePurpose, take bool) (domain.Challenge, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e := s.entries[k]
	if e == nil {
		return domain.Challenge{}, domain.ErrChallengeExpired
	}
	c := e.challenge
	if !s.clock.Now().Before(c.ExpiresAt) {
		s.drop(k)
		return domain.Challenge{}, domain.ErrChallengeExpired
	}
	if c.Purpose != purpose {
		return domain.Challenge{}, domain.ErrChallengeExpired
	}
	if take {
		delete(s.entries, k) // The caller now owns the original DEK.
	} else {
		c.DEK = bytes.Clone(c.DEK)
	}
	return c, nil
}

func (s *ChallengeStore) Fail(token string) {
	k := hashToken(token)
	s.mu.Lock()
	defer s.mu.Unlock()
	if e := s.entries[k]; e != nil {
		e.attempts++
		if e.attempts >= s.cfg.MaxAttempts || !s.clock.Now().Before(e.challenge.ExpiresAt) {
			s.drop(k)
		}
	}
}

func (s *ChallengeStore) drop(k key) {
	zero(s.entries[k].challenge.DEK)
	delete(s.entries, k)
}

func (s *ChallengeStore) DeleteUser(userID string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for k, e := range s.entries {
		if e.challenge.UserID == userID {
			s.drop(k)
			n++
		}
	}
	return n
}

func (s *ChallengeStore) Sweep() {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.clock.Now()
	for k, e := range s.entries {
		if !now.Before(e.challenge.ExpiresAt) {
			s.drop(k)
		}
	}
}

type EnrollmentConfig struct {
	MaxAttempts int
	MaxTotal    int
}

type enrollmentEntry struct {
	id         key
	enrollment domain.MFAEnrollment
	attempts   int
}

type EnrollmentStore struct {
	mu     sync.Mutex
	clock  app.Clock
	cfg    EnrollmentConfig
	byUser map[string]*enrollmentEntry
}

func NewEnrollmentStore(clock app.Clock, cfg EnrollmentConfig) *EnrollmentStore {
	if cfg.MaxAttempts <= 0 {
		cfg.MaxAttempts = defaultAttempts
	}
	if cfg.MaxTotal <= 0 {
		cfg.MaxTotal = defaultTotal
	}
	return &EnrollmentStore{clock: clock, cfg: cfg, byUser: make(map[string]*enrollmentEntry)}
}

func (s *EnrollmentStore) Put(e domain.MFAEnrollment) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.clock.Now()
	if !now.Before(e.ExpiresAt) {
		zero(e.Secret)
		return domain.ErrChallengeExpired
	}
	if s.byUser[e.UserID] != nil {
		s.drop(e.UserID)
	} else if len(s.byUser) >= s.cfg.MaxTotal {
		s.sweep(now)
		if len(s.byUser) >= s.cfg.MaxTotal {
			zero(e.Secret)
			return domain.ErrTooManyAttempts
		}
	}
	k := hashToken(e.ID)
	e.ID = ""
	s.byUser[e.UserID] = &enrollmentEntry{id: k, enrollment: e}
	return nil
}

func (s *EnrollmentStore) Get(userID, id string) (domain.MFAEnrollment, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e := s.byUser[userID]
	if e == nil || e.id != hashToken(id) {
		return domain.MFAEnrollment{}, domain.ErrChallengeExpired
	}
	if !s.clock.Now().Before(e.enrollment.ExpiresAt) {
		s.drop(userID)
		return domain.MFAEnrollment{}, domain.ErrChallengeExpired
	}
	out := e.enrollment
	out.ID = id
	out.Secret = bytes.Clone(out.Secret)
	return out, nil
}

func (s *EnrollmentStore) Fail(userID, id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if e := s.byUser[userID]; e != nil && e.id == hashToken(id) {
		e.attempts++
		if e.attempts >= s.cfg.MaxAttempts || !s.clock.Now().Before(e.enrollment.ExpiresAt) {
			s.drop(userID)
		}
	}
}

func (s *EnrollmentStore) drop(userID string) {
	zero(s.byUser[userID].enrollment.Secret)
	delete(s.byUser, userID)
}

func (s *EnrollmentStore) DeleteUser(userID string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.byUser[userID] == nil {
		return 0
	}
	s.drop(userID)
	return 1
}

func (s *EnrollmentStore) Sweep() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sweep(s.clock.Now())
}

func (s *EnrollmentStore) sweep(now time.Time) {
	for userID, e := range s.byUser {
		if !now.Before(e.enrollment.ExpiresAt) {
			s.drop(userID)
		}
	}
}
