package crypto

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"
)

func decodedLen(t *testing.T, s string) int {
	t.Helper()
	b, err := base64.RawStdEncoding.DecodeString(s)
	if err != nil {
		t.Fatalf("decode %q: %v", s, err)
	}
	return len(b)
}

func TestPasswordHasherRoundTrip(t *testing.T) {
	t.Parallel()
	h := NewPasswordHasher(testParams())
	const password = "correct horse battery staple"
	encoded, err := h.Hash(password)
	if err != nil {
		t.Fatalf("Hash: %v", err)
	}
	if want := "$argon2id$v=19$m=64,t=1,p=1$"; !strings.HasPrefix(encoded, want) {
		t.Fatalf("Hash = %q, want prefix %q", encoded, want)
	}
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 {
		t.Fatalf("Hash = %q, want 6 '$'-separated parts", encoded)
	}
	if got := decodedLen(t, parts[4]); got != 16 {
		t.Errorf("salt is %d bytes, want 16", got)
	}
	if got := decodedLen(t, parts[5]); got != 32 {
		t.Errorf("hash is %d bytes, want 32", got)
	}
	ok, err := h.Verify(password, encoded)
	if err != nil || !ok {
		t.Fatalf("Verify(right password) = %v, %v; want true, nil", ok, err)
	}
	again, err := h.Hash(password)
	if err != nil {
		t.Fatalf("Hash: %v", err)
	}
	if again == encoded {
		t.Fatal("two hashes of the same password are equal; the salt is not random")
	}
}

func TestPasswordHasherWrongPassword(t *testing.T) {
	t.Parallel()
	h := NewPasswordHasher(testParams())
	encoded, err := h.Hash("password-1")
	if err != nil {
		t.Fatalf("Hash: %v", err)
	}
	for _, pw := range []string{"password-2", "", "Password-1", "password-1 "} {
		ok, err := h.Verify(pw, encoded)
		if err != nil || ok {
			t.Errorf("Verify(%q) = %v, %v; want false, nil", pw, ok, err)
		}
	}
}

func TestPasswordHasherUsesStoredParams(t *testing.T) {
	t.Parallel()
	old := NewPasswordHasher(Argon2Params{MemoryKiB: 128, Time: 2, Threads: 2})
	encoded, err := old.Hash("s3cret-pass")
	if err != nil {
		t.Fatalf("Hash: %v", err)
	}
	if !strings.Contains(encoded, "$m=128,t=2,p=2$") {
		t.Fatalf("Hash = %q, want params m=128,t=2,p=2", encoded)
	}
	ok, err := NewPasswordHasher(testParams()).Verify("s3cret-pass", encoded)
	if err != nil || !ok {
		t.Fatalf("Verify with other configured params = %v, %v; want true, nil", ok, err)
	}
}

func TestPasswordHasherZeroParamsAndZeroValue(t *testing.T) {
	t.Parallel()
	encoded, err := NewPasswordHasher(Argon2Params{}).Hash("pw")
	if err != nil {
		t.Fatalf("Hash: %v", err)
	}
	if want := "$argon2id$v=19$m=8,t=1,p=1$"; !strings.HasPrefix(encoded, want) {
		t.Fatalf("Hash = %q, want prefix %q", encoded, want)
	}
	var zero PasswordHasher
	ok, err := zero.Verify("pw", encoded)
	if err != nil || !ok {
		t.Fatalf("zero-value Verify = %v, %v; want true, nil", ok, err)
	}
	if _, err := zero.Hash("pw"); err != nil {
		t.Fatalf("zero-value Hash: %v", err)
	}
}

func TestPasswordHasherMalformed(t *testing.T) {
	t.Parallel()
	h := NewPasswordHasher(testParams())
	valid, err := h.Hash("pw")
	if err != nil {
		t.Fatalf("Hash: %v", err)
	}
	parts := strings.Split(valid, "$")
	with := func(i int, v string) string {
		p := append([]string(nil), parts...)
		p[i] = v
		return strings.Join(p, "$")
	}
	short := base64.RawStdEncoding.EncodeToString([]byte("1234567"))
	long := base64.RawStdEncoding.EncodeToString(make([]byte, 65))
	tests := []struct {
		name    string
		encoded string
	}{
		{"empty", ""},
		{"not phc", "hunter2"},
		{"bcrypt", "$2a$10$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ01234"},
		{"argon2i", with(1, "argon2i")},
		{"leading text", "x" + valid},
		{"extra segment", valid + "$AAAA"},
		{"missing segment", strings.Join(parts[:5], "$")},
		{"version 16", with(2, "v=16")},
		{"version without key", with(2, "19")},
		{"two params", with(3, "m=64,t=1")},
		{"four params", with(3, "m=64,t=1,p=1,k=2")},
		{"params out of order", with(3, "t=1,m=64,p=1")},
		{"memory zero", with(3, "m=0,t=1,p=1")},
		{"memory too large", with(3, "m=2097152,t=1,p=1")},
		{"memory negative", with(3, "m=-1,t=1,p=1")},
		{"memory not a number", with(3, "m=abc,t=1,p=1")},
		{"time zero", with(3, "m=64,t=0,p=1")},
		{"time too large", with(3, "m=64,t=4096,p=1")},
		{"threads zero", with(3, "m=64,t=1,p=0")},
		{"threads overflow", with(3, "m=64,t=1,p=256")},
		{"salt not base64", with(4, "!!!!")},
		{"salt padded", with(4, parts[4]+"==")},
		{"salt too short", with(4, short)},
		{"salt too long", with(4, long)},
		{"salt empty", with(4, "")},
		{"hash not base64", with(5, "@@@@")},
		{"hash too short", with(5, short)},
		{"hash too long", with(5, long)},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ok, err := h.Verify("pw", tc.encoded)
			if ok || !errors.Is(err, ErrMalformedHash) {
				t.Fatalf("Verify(%q) = %v, %v; want false, ErrMalformedHash", tc.encoded, ok, err)
			}
		})
	}
}
