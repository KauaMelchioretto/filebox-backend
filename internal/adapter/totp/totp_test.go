package totp

import (
	"bytes"
	"testing"
	"time"
)

func TestRFC6238SHA1(t *testing.T) {
	auth := New()
	secret := []byte("12345678901234567890")
	for _, v := range []struct {
		unix   int64
		digits string
	}{
		{59, "94287082"}, {1111111109, "07081804"}, {1111111111, "14050471"},
		{1234567890, "89005924"}, {2000000000, "69279037"}, {20000000000, "65353130"},
	} {
		if step, ok := auth.Match(secret, v.digits[2:], time.Unix(v.unix, 0)); !ok || step != v.unix/30 {
			t.Errorf("at %d: step=%d ok=%t", v.unix, step, ok)
		}
	}
}

func TestMatchWindow(t *testing.T) {
	auth := New()
	secret := []byte("12345678901234567890")
	for _, v := range []struct {
		at   int64
		code string
		want int64
		ok   bool
	}{
		{29, "755224", 0, true}, {29, "287082", 1, true}, {29, "359152", 0, false},
		{30, "755224", 0, true}, {30, "287082", 1, true}, {30, "359152", 2, true},
		{60, "755224", 0, false}, {1111111109, "81804", 0, false}, {1111111109, "081804", 37037036, true},
		{59, "287082 ", 0, false}, {59, "94287082", 0, false},
	} {
		if step, ok := auth.Match(secret, v.code, time.Unix(v.at, 0)); step != v.want || ok != v.ok {
			t.Errorf("at %d with %q: step=%d ok=%t", v.at, v.code, step, ok)
		}
	}
}

func TestProvisioning(t *testing.T) {
	auth := New()
	a, err := auth.NewSecret()
	if err != nil || len(a) != 20 {
		t.Fatalf("new secret: len=%d err=%v", len(a), err)
	}
	b, err := auth.NewSecret()
	if err != nil || len(b) != 20 || bytes.Equal(a, b) {
		t.Fatal("expected independent 160-bit secrets")
	}
	if auth.Encode([]byte("foo")) != "MZXW6" {
		t.Fatal("expected unpadded base32")
	}
	const want = "otpauth://totp/Filebox:Ana%20%2B%2F%3F%3A%C3%A9?secret=MZXW6&issuer=Filebox&algorithm=SHA1&digits=6&period=30"
	if got := auth.URI([]byte("foo"), "Ana +/?:é"); got != want {
		t.Errorf("URI = %q", got)
	}
}
