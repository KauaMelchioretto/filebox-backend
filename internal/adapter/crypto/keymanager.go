package crypto

import (
	"crypto/cipher"
	"fmt"

	"github.com/KauaMelchioretto/filebox-backend/internal/app"
	"github.com/KauaMelchioretto/filebox-backend/internal/domain"
)

const (
	// dataKeyLen is the size of a DEK and of every AES-256 key derived here.
	dataKeyLen = 32
	// wrapVersion is the first byte of a wrapped key.
	wrapVersion = 0x01
	// wrapSaltLen is the Argon2id salt size inside a wrapped key.
	wrapSaltLen = 16
	// gcmNonceLen and gcmTagLen are AES-GCM's standard nonce and tag sizes.
	gcmNonceLen = 12
	gcmTagLen   = 16
	// wrappedKeyLen is version ‖ salt ‖ nonce ‖ encrypted DEK ‖ tag.
	wrappedKeyLen = 1 + wrapSaltLen + gcmNonceLen + dataKeyLen + gcmTagLen
	// dekAADPrefix is followed by the user id in a wrapped key's AAD.
	dekAADPrefix = "filebox:dek:v1:"
)

// KeyManager implements app.KeyManager. A wrapped key is
// 0x01 ‖ salt(16) ‖ nonce(12) ‖ AES-256-GCM(KEK, DEK, AAD = "filebox:dek:v1:" ‖ userID),
// where KEK = Argon2id(password, salt, configured params, 32 bytes). The parameters are not
// stored in the wrapped key, so they must not change while keys wrapped with them exist.
// It is safe for concurrent use.
type KeyManager struct {
	params  Argon2Params
	limiter *Limiter
}

var _ app.KeyManager = (*KeyManager)(nil)

// NewKeyManager returns a KeyManager deriving KEKs with params p. Derivations are bounded by
// a Limiter (default: its own, with DefaultMaxConcurrentDerivations slots; see WithLimiter).
func NewKeyManager(p Argon2Params, opts ...Option) *KeyManager {
	o := applyOptions(opts)
	return &KeyManager{params: p.normalized(), limiter: o.limiter}
}

// NewDataKey returns a new random 32-byte DEK.
func (m *KeyManager) NewDataKey() ([]byte, error) {
	dek, err := randomBytes(dataKeyLen)
	if err != nil {
		return nil, fmt.Errorf("crypto: new data key: %w", err)
	}
	return dek, nil
}

// Wrap seals the 32-byte dek with a KEK derived from password and a fresh salt, bound to
// userID. A dek of another size returns an error wrapping domain.ErrInvalidInput.
func (m *KeyManager) Wrap(password, userID string, dek []byte) ([]byte, error) {
	if len(dek) != dataKeyLen {
		return nil, fmt.Errorf("crypto: wrap: %w: data key must be %d bytes", domain.ErrInvalidInput, dataKeyLen)
	}
	salt, err := randomBytes(wrapSaltLen)
	if err != nil {
		return nil, fmt.Errorf("crypto: wrap: %w", err)
	}
	nonce, err := randomBytes(gcmNonceLen)
	if err != nil {
		return nil, fmt.Errorf("crypto: wrap: %w", err)
	}
	aead, err := m.kek(password, salt)
	if err != nil {
		return nil, fmt.Errorf("crypto: wrap: %w", err)
	}
	out := make([]byte, 0, wrappedKeyLen)
	out = append(out, wrapVersion)
	out = append(out, salt...)
	out = append(out, nonce...)
	return aead.Seal(out, nonce, dek, dekAAD(userID)), nil
}

// Unwrap opens a key sealed by Wrap. A wrong password or userID returns
// domain.ErrInvalidCredentials; a malformed value or unknown version returns an error
// wrapping it, so callers cannot tell the cases apart.
func (m *KeyManager) Unwrap(password, userID string, wrapped []byte) ([]byte, error) {
	if len(wrapped) == 0 || wrapped[0] != wrapVersion {
		return nil, fmt.Errorf("crypto: unwrap: unknown wrapped key version: %w", domain.ErrInvalidCredentials)
	}
	if len(wrapped) != wrappedKeyLen {
		return nil, fmt.Errorf("crypto: unwrap: malformed wrapped key: %w", domain.ErrInvalidCredentials)
	}
	salt := wrapped[1 : 1+wrapSaltLen]
	nonce := wrapped[1+wrapSaltLen : 1+wrapSaltLen+gcmNonceLen]
	sealed := wrapped[1+wrapSaltLen+gcmNonceLen:]
	aead, err := m.kek(password, salt)
	if err != nil {
		return nil, fmt.Errorf("crypto: unwrap: %w", err)
	}
	dek, err := aead.Open(nil, nonce, sealed, dekAAD(userID))
	if err != nil {
		return nil, domain.ErrInvalidCredentials
	}
	return dek, nil
}

// kek derives the key-encryption key and returns AES-256-GCM under it.
func (m *KeyManager) kek(password string, salt []byte) (cipher.AEAD, error) {
	key := m.limiter.derive([]byte(password), salt, m.params, dataKeyLen)
	defer clear(key) // the cipher keeps its own expanded copy
	return newGCM(key)
}

// dekAAD is the additional data binding a wrapped key to its user.
func dekAAD(userID string) []byte { return []byte(dekAADPrefix + userID) }
