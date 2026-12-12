package crypto

import (
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"

	"github.com/KauaMelchioretto/filebox-backend/internal/app"
	"golang.org/x/crypto/argon2"
)

const (
	// passwordSaltLen is the salt size of new password hashes.
	passwordSaltLen = 16
	// passwordKeyLen is the Argon2id output size of new password hashes.
	passwordKeyLen = 32
	// maxVerifyMemoryKiB caps the memory cost (1 GiB) Verify accepts from an encoded hash,
	// unless the configured cost is higher.
	maxVerifyMemoryKiB = 1 << 20
	// maxVerifyTime caps the time cost Verify accepts from an encoded hash, unless the
	// configured cost is higher.
	maxVerifyTime = 1 << 10
	// minSaltLen is the shortest salt Verify accepts.
	minSaltLen = 8
	// minHashLen is the shortest hash Verify accepts.
	minHashLen = 16
	// maxPHCFieldLen is the longest salt or hash Verify accepts.
	maxPHCFieldLen = 64
)

// ErrMalformedHash is returned (wrapped) by PasswordHasher.Verify for an encoded hash it
// cannot parse or whose parameters are out of range.
var ErrMalformedHash = errors.New("crypto: malformed password hash")

// PasswordHasher implements app.PasswordHasher with Argon2id, encoded as the PHC string
// "$argon2id$v=19$m=<KiB>,t=<passes>,p=<threads>$<salt>$<hash>" (unpadded standard base64).
// It is safe for concurrent use.
type PasswordHasher struct {
	params  Argon2Params
	limiter *Limiter
}

var _ app.PasswordHasher = (*PasswordHasher)(nil)

// NewPasswordHasher returns a hasher producing hashes with params p, a 16-byte random salt
// and a 32-byte key. Derivations are bounded by a Limiter (default: its own, with
// DefaultMaxConcurrentDerivations slots; see WithLimiter).
func NewPasswordHasher(p Argon2Params, opts ...Option) *PasswordHasher {
	o := applyOptions(opts)
	return &PasswordHasher{params: p.normalized(), limiter: o.limiter}
}

// Hash returns the PHC-encoded Argon2id hash of password.
func (h *PasswordHasher) Hash(password string) (string, error) {
	salt, err := randomBytes(passwordSaltLen)
	if err != nil {
		return "", fmt.Errorf("crypto: hash password: %w", err)
	}
	p := h.params.normalized()
	key := h.limiter.derive([]byte(password), salt, p, passwordKeyLen)
	return encodePHC(p, salt, key), nil
}

// Verify reports whether password matches encoded, comparing in constant time. It uses the
// parameters stored in encoded, so hashes made with older settings keep verifying. A wrong
// password returns (false, nil); an encoded value it cannot use returns an error wrapping
// ErrMalformedHash.
func (h *PasswordHasher) Verify(password, encoded string) (bool, error) {
	limit := Argon2Params{
		MemoryKiB: max(maxVerifyMemoryKiB, h.params.MemoryKiB),
		Time:      max(maxVerifyTime, h.params.Time),
	}
	p, salt, want, err := decodePHC(encoded, limit)
	if err != nil {
		return false, err
	}
	got := h.limiter.derive([]byte(password), salt, p, uint32(len(want)))
	return subtle.ConstantTimeCompare(got, want) == 1, nil
}

// encodePHC formats an Argon2id hash as a PHC string.
func encodePHC(p Argon2Params, salt, key []byte) string {
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, p.MemoryKiB, p.Time, p.Threads,
		base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(key))
}

// decodePHC parses a PHC string made by encodePHC. Memory and time costs above limit are
// rejected so a crafted hash cannot exhaust the machine.
func decodePHC(encoded string, limit Argon2Params) (Argon2Params, []byte, []byte, error) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" {
		return Argon2Params{}, nil, nil, fmt.Errorf("%w: not an argon2id PHC string", ErrMalformedHash)
	}
	if parts[2] != "v="+strconv.Itoa(argon2.Version) {
		return Argon2Params{}, nil, nil, fmt.Errorf("%w: unsupported version %q", ErrMalformedHash, parts[2])
	}
	fields := strings.Split(parts[3], ",")
	if len(fields) != 3 {
		return Argon2Params{}, nil, nil, fmt.Errorf("%w: want parameters m,t,p", ErrMalformedHash)
	}
	m, err := parseParam(fields[0], "m=", uint64(limit.MemoryKiB))
	if err != nil {
		return Argon2Params{}, nil, nil, err
	}
	t, err := parseParam(fields[1], "t=", uint64(limit.Time))
	if err != nil {
		return Argon2Params{}, nil, nil, err
	}
	threads, err := parseParam(fields[2], "p=", math.MaxUint8)
	if err != nil {
		return Argon2Params{}, nil, nil, err
	}
	salt, err := decodeField(parts[4], "salt", minSaltLen)
	if err != nil {
		return Argon2Params{}, nil, nil, err
	}
	key, err := decodeField(parts[5], "hash", minHashLen)
	if err != nil {
		return Argon2Params{}, nil, nil, err
	}
	p := Argon2Params{MemoryKiB: uint32(m), Time: uint32(t), Threads: uint8(threads)}
	return p, salt, key, nil
}

// parseParam parses "<prefix><decimal>" with the value in [1, hi].
func parseParam(field, prefix string, hi uint64) (uint64, error) {
	s, ok := strings.CutPrefix(field, prefix)
	if !ok {
		return 0, fmt.Errorf("%w: want parameter %q, got %q", ErrMalformedHash, prefix, field)
	}
	v, err := strconv.ParseUint(s, 10, 64)
	if err != nil || v < 1 || v > hi {
		return 0, fmt.Errorf("%w: parameter %q out of range", ErrMalformedHash, field)
	}
	return v, nil
}

// decodeField decodes an unpadded base64 salt or hash of minLen to maxPHCFieldLen bytes.
func decodeField(s, name string, minLen int) ([]byte, error) {
	b, err := base64.RawStdEncoding.Strict().DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("%w: %s is not unpadded base64: %w", ErrMalformedHash, name, err)
	}
	if len(b) < minLen || len(b) > maxPHCFieldLen {
		return nil, fmt.Errorf("%w: %s length %d out of range", ErrMalformedHash, name, len(b))
	}
	return b, nil
}
