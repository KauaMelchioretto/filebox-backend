// Package crypto implements Filebox's cryptographic ports as specified in
// docs/ARCHITECTURE.md: Argon2id password hashing (PasswordHasher), per-user data-key
// wrapping (KeyManager) and sealing of document streams and metadata (Sealer).
package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"fmt"

	"golang.org/x/crypto/argon2"
)

// DefaultMaxConcurrentDerivations bounds how many Argon2 derivations run at once when no
// Limiter is configured. Each derivation holds Argon2Params.MemoryKiB of RAM, so the bound
// caps the memory that bursts of logins and sign-ups can take.
const DefaultMaxConcurrentDerivations = 2

// Argon2Params are Argon2id cost parameters. Values below what Argon2id accepts are raised
// to its minimums (one pass, one thread, 8 KiB of memory per thread).
type Argon2Params struct {
	// MemoryKiB is the memory cost in KiB.
	MemoryKiB uint32
	// Time is the number of passes over the memory.
	Time uint32
	// Threads is the degree of parallelism.
	Threads uint8
}

// normalized returns p raised to the minimums argon2.IDKey accepts, so it never panics.
// The memory floor is the same adjustment argon2.IDKey makes itself.
func (p Argon2Params) normalized() Argon2Params {
	if p.Time < 1 {
		p.Time = 1
	}
	if p.Threads < 1 {
		p.Threads = 1
	}
	if floor := 8 * uint32(p.Threads); p.MemoryKiB < floor {
		p.MemoryKiB = floor
	}
	return p
}

// Limiter bounds how many Argon2 derivations run at once. Share one Limiter between the
// PasswordHasher and the KeyManager (WithLimiter) to bound the whole process.
// Create it with NewLimiter.
type Limiter struct {
	slots chan struct{}
}

// NewLimiter returns a Limiter that lets n derivations run at once; n < 1 means 1.
func NewLimiter(n int) *Limiter {
	if n < 1 {
		n = 1
	}
	return &Limiter{slots: make(chan struct{}, n)}
}

// derive runs Argon2id once a slot is free. A nil or zero Limiter does not limit.
func (l *Limiter) derive(password, salt []byte, p Argon2Params, keyLen uint32) []byte {
	if l != nil && l.slots != nil {
		l.slots <- struct{}{}
		defer func() { <-l.slots }()
	}
	p = p.normalized()
	return argon2.IDKey(password, salt, p.Time, p.MemoryKiB, p.Threads, keyLen)
}

// Option configures NewPasswordHasher and NewKeyManager.
type Option func(*options)

type options struct {
	limiter *Limiter
}

// WithLimiter makes the constructed value use l; a nil l keeps the default Limiter.
func WithLimiter(l *Limiter) Option {
	return func(o *options) {
		if l != nil {
			o.limiter = l
		}
	}
}

// WithMaxConcurrent gives the constructed value its own Limiter of n slots.
func WithMaxConcurrent(n int) Option {
	return func(o *options) { o.limiter = NewLimiter(n) }
}

// applyOptions applies opts over the defaults.
func applyOptions(opts []Option) options {
	var o options
	for _, opt := range opts {
		if opt != nil {
			opt(&o)
		}
	}
	if o.limiter == nil {
		o.limiter = NewLimiter(DefaultMaxConcurrentDerivations)
	}
	return o
}

// randomBytes returns n bytes from crypto/rand.
func randomBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return nil, fmt.Errorf("read random bytes: %w", err)
	}
	return b, nil
}

// newGCM returns AES-256-GCM (12-byte nonce, 16-byte tag) under a 32-byte key.
func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("aes: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("gcm: %w", err)
	}
	return aead, nil
}
