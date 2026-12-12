package crypto

import (
	"bytes"
	"errors"
	"testing"

	"github.com/KauaMelchioretto/filebox-backend/internal/domain"
)

func TestKeyManagerNewDataKey(t *testing.T) {
	t.Parallel()
	km := NewKeyManager(testParams())
	a, err := km.NewDataKey()
	if err != nil {
		t.Fatalf("NewDataKey: %v", err)
	}
	b, err := km.NewDataKey()
	if err != nil {
		t.Fatalf("NewDataKey: %v", err)
	}
	if len(a) != 32 || len(b) != 32 {
		t.Fatalf("data keys are %d and %d bytes, want 32", len(a), len(b))
	}
	if bytes.Equal(a, b) {
		t.Fatal("two data keys are equal")
	}
}

func TestKeyManagerWrapUnwrap(t *testing.T) {
	t.Parallel()
	km := NewKeyManager(testParams())
	dek, err := km.NewDataKey()
	if err != nil {
		t.Fatalf("NewDataKey: %v", err)
	}
	wrapped, err := km.Wrap("pass-word", "user-1", dek)
	if err != nil {
		t.Fatalf("Wrap: %v", err)
	}
	if want := 1 + 16 + 12 + 32 + 16; len(wrapped) != want || wrapped[0] != 0x01 {
		t.Fatalf("wrapped key is %d bytes with version %#x, want %d bytes with version 0x01", len(wrapped), wrapped[0], want)
	}
	got, err := km.Unwrap("pass-word", "user-1", wrapped)
	if err != nil {
		t.Fatalf("Unwrap: %v", err)
	}
	if !bytes.Equal(got, dek) {
		t.Fatal("Unwrap returned a different key")
	}
	again, err := km.Wrap("pass-word", "user-1", dek)
	if err != nil {
		t.Fatalf("Wrap: %v", err)
	}
	if bytes.Equal(again, wrapped) {
		t.Fatal("two wraps of the same key are equal; salt and nonce are not random")
	}
}

func TestKeyManagerUnwrapRejects(t *testing.T) {
	t.Parallel()
	km := NewKeyManager(testParams())
	dek := bytes.Repeat([]byte{7}, 32)
	wrapped, err := km.Wrap("pass-word", "user-1", dek)
	if err != nil {
		t.Fatalf("Wrap: %v", err)
	}
	flip := func(i int) []byte {
		b := bytes.Clone(wrapped)
		b[i] ^= 0x01
		return b
	}
	tests := []struct {
		name     string
		password string
		userID   string
		wrapped  []byte
	}{
		{"wrong password", "pass-wordx", "user-1", wrapped},
		{"empty password", "", "user-1", wrapped},
		{"wrong user id", "pass-word", "user-2", wrapped},
		{"flipped version", "pass-word", "user-1", flip(0)},
		{"flipped salt", "pass-word", "user-1", flip(1)},
		{"flipped nonce", "pass-word", "user-1", flip(1 + 16)},
		{"flipped ciphertext", "pass-word", "user-1", flip(1 + 16 + 12)},
		{"flipped tag", "pass-word", "user-1", flip(len(wrapped) - 1)},
		{"unknown version", "pass-word", "user-1", append([]byte{0x02}, wrapped[1:]...)},
		{"truncated", "pass-word", "user-1", wrapped[:len(wrapped)-1]},
		{"extended", "pass-word", "user-1", append(bytes.Clone(wrapped), 0)},
		{"empty", "pass-word", "user-1", nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := km.Unwrap(tc.password, tc.userID, tc.wrapped)
			if !errors.Is(err, domain.ErrInvalidCredentials) || got != nil {
				t.Fatalf("Unwrap = %x, %v; want nil, ErrInvalidCredentials", got, err)
			}
		})
	}
}

func TestKeyManagerWrapRejectsBadKey(t *testing.T) {
	t.Parallel()
	km := NewKeyManager(testParams())
	for _, dek := range [][]byte{nil, make([]byte, 16), make([]byte, 33)} {
		if _, err := km.Wrap("pass-word", "user-1", dek); !errors.Is(err, domain.ErrInvalidInput) {
			t.Errorf("Wrap(%d-byte key) error = %v, want ErrInvalidInput", len(dek), err)
		}
	}
}
