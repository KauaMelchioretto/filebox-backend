package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"fmt"
	"strconv"
	"strings"

	"github.com/KauaMelchioretto/filebox-backend/internal/app"
	"github.com/KauaMelchioretto/filebox-backend/internal/domain"
)

// MFASealer writes with the highest version and can read any configured version.
type MFASealer struct {
	current int
	keys    map[int]cipher.AEAD
}

var _ app.MFASealer = (*MFASealer)(nil)

// ParseMFAKeys accepts comma-separated or line-oriented version:base64 pairs.
func ParseMFAKeys(input string) (map[int][]byte, error) {
	keys := make(map[int][]byte)
	for line := range strings.SplitSeq(input, "\n") {
		line, _, _ = strings.Cut(line, "#")
		if strings.TrimSpace(line) == "" {
			continue
		}
		for item := range strings.SplitSeq(line, ",") {
			prefix, encoded, ok := strings.Cut(strings.TrimSpace(item), ":")
			version, err := strconv.Atoi(strings.TrimSpace(prefix))
			if !ok || err != nil || version <= 0 || keys[version] != nil {
				return nil, fmt.Errorf("crypto: invalid or duplicate MFA key version: %w", domain.ErrInvalidInput)
			}
			key, err := base64.StdEncoding.Strict().DecodeString(strings.TrimSpace(encoded))
			if err != nil || len(key) != dataKeyLen {
				return nil, fmt.Errorf("crypto: expected a base64-encoded 32-byte MFA key: %w", domain.ErrInvalidInput)
			}
			keys[version] = key
		}
	}
	return keys, nil
}

// NewMFASealer fails closed for an empty or invalid key set.
func NewMFASealer(keys map[int][]byte) *MFASealer {
	s := &MFASealer{keys: make(map[int]cipher.AEAD, len(keys))}
	for v, key := range keys {
		if v <= 0 || len(key) != dataKeyLen {
			return &MFASealer{}
		}
		block, err := aes.NewCipher(key)
		if err != nil {
			return &MFASealer{}
		}
		aead, err := cipher.NewGCMWithRandomNonce(block)
		if err != nil {
			return &MFASealer{}
		}
		s.keys[v] = aead
		s.current = max(s.current, v)
	}
	return s
}

func (s *MFASealer) Available() bool     { return s.current != 0 }
func (s *MFASealer) CurrentVersion() int { return s.current }

func mfaAAD(version int, userID, factorID string) []byte {
	return fmt.Appendf(nil, "filebox:mfa:v1:%d:%d:%s:%s", version, len(userID), userID, factorID)
}

func (s *MFASealer) Seal(userID, factorID string, secret []byte) ([]byte, int, error) {
	if !s.Available() {
		return nil, 0, domain.ErrMFAUnavailable
	}
	v := s.current
	// GCM prepends its random 96-bit nonce.
	return s.keys[v].Seal(nil, nil, secret, mfaAAD(v, userID, factorID)), v, nil
}

func (s *MFASealer) Open(userID, factorID string, keyVersion int, sealed []byte) ([]byte, error) {
	aead := s.keys[keyVersion]
	if aead == nil {
		return nil, domain.ErrMFAUnavailable
	}
	plain, err := aead.Open(nil, nil, sealed, mfaAAD(keyVersion, userID, factorID))
	if err != nil {
		return nil, domain.ErrMFAUnavailable
	}
	return plain, nil
}
