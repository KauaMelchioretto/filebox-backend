package crypto

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/KauaMelchioretto/filebox-backend/internal/domain"
)

func TestSealerDedupKey(t *testing.T) {
	s := NewSealer()
	dekA := bytes.Repeat([]byte{1}, dataKeyLen)
	dekB := bytes.Repeat([]byte{2}, dataKeyLen)
	sum := sha256.Sum256([]byte("same content"))
	other := sha256.Sum256([]byte("other content"))

	a1, err := s.DedupKey(dekA, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	a2, err := s.DedupKey(dekA, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a1, a2) || len(a1) != sha256.Size {
		t.Fatalf("dedup key is not deterministic or has length %d", len(a1))
	}
	if bytes.Equal(a1, sum[:]) {
		t.Fatal("dedup key equals the plaintext content hash")
	}
	b, err := s.DedupKey(dekB, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(a1, b) {
		t.Fatal("different users got the same dedup key")
	}
	o, err := s.DedupKey(dekA, other[:])
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(a1, o) {
		t.Fatal("different content got the same dedup key")
	}
}

func TestSealerDedupKeyRejectsBadInput(t *testing.T) {
	s := NewSealer()
	sum := sha256.Sum256(nil)
	if _, err := s.DedupKey([]byte("short"), sum[:]); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("short dek: error = %v", err)
	}
	if _, err := s.DedupKey(bytes.Repeat([]byte{1}, dataKeyLen), []byte("x")); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("short hash: error = %v", err)
	}
}
