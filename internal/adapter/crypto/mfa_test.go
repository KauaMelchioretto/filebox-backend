package crypto

import (
	"bytes"
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	"github.com/KauaMelchioretto/filebox-backend/internal/domain"
)

func TestParseMFAKeys(t *testing.T) {
	enc := func(n int) string { return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, n)) }
	key := enc(32)
	keys, err := ParseMFAKeys(" # comment\r\n\n 2:" + key + ",1:" + key + "\n3:" + key + " # end\n")
	if err != nil || len(keys) != 3 || len(keys[1]) != 32 {
		t.Fatalf("parse: count=%d err=%v", len(keys), err)
	}
	for _, bad := range []string{"1:" + key + "\n1:" + key, "0:" + key, "-1:" + key, "1:" + enc(31), "2:" + enc(33), "1:private", "private:" + key, "1:" + key + ","} {
		_, err := ParseMFAKeys(bad)
		if err == nil || strings.Contains(err.Error(), key) || strings.Contains(err.Error(), "private") {
			t.Fatal("expected a redacted configuration error")
		}
	}
	for _, keys := range []map[int][]byte{nil, {0: make([]byte, 32)}, {1: make([]byte, 32), 2: make([]byte, 16)}} {
		s := NewMFASealer(keys)
		if s.Available() || s.CurrentVersion() != 0 {
			t.Fatal("invalid key set enabled")
		}
		if _, _, err := s.Seal("u", "f", nil); !errors.Is(err, domain.ErrMFAUnavailable) {
			t.Fatal(err)
		}
		if _, err := s.Open("u", "f", 1, nil); !errors.Is(err, domain.ErrMFAUnavailable) {
			t.Fatal(err)
		}
	}
}

func TestMFASealerRotationAndBinding(t *testing.T) {
	key := bytes.Repeat([]byte{1}, 32)
	old := NewMFASealer(map[int][]byte{1: key})
	s := NewMFASealer(map[int][]byte{3: bytes.Repeat([]byte{2}, 32), 1: key, 2: key})
	clear(key)
	secret := bytes.Repeat([]byte{9}, 20)
	sealed, v, err := old.Seal("a:b", "c", secret)
	if err != nil || v != 1 || len(sealed) != len(secret)+28 {
		t.Fatal(v, err)
	}
	another, _, err := old.Seal("a:b", "c", secret)
	if err != nil || bytes.Equal(sealed, another) {
		t.Fatal("expected fresh nonce")
	}
	if plain, err := s.Open("a:b", "c", 1, sealed); err != nil || !bytes.Equal(plain, secret) {
		t.Fatal("cannot read prior key", err)
	}
	if _, v, err := s.Seal("u", "f", secret); err != nil || v != 3 || s.CurrentVersion() != 3 || !s.Available() {
		t.Fatal(v, err)
	}
	tampered := bytes.Clone(sealed)
	tampered[len(tampered)-1] ^= 1
	for _, tc := range []struct {
		user, factor string
		version      int
		data         []byte
	}{
		{"a", "b:c", 1, sealed}, {"a:b", "d", 1, sealed}, {"b", "c", 1, sealed},
		{"a:b", "c", 2, sealed}, {"a:b", "c", 3, sealed}, {"a:b", "c", 4, sealed},
		{"a:b", "c", 1, tampered}, {"a:b", "c", 1, sealed[:5]},
	} {
		if plain, err := s.Open(tc.user, tc.factor, tc.version, tc.data); plain != nil || !errors.Is(err, domain.ErrMFAUnavailable) {
			t.Fatal("accepted invalid ciphertext or binding", err)
		}
	}
}
