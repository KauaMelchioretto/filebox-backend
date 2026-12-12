package crypto

import (
	"testing"
	"time"
)

// testParams keeps Argon2 cheap so the tests stay fast.
func testParams() Argon2Params { return Argon2Params{MemoryKiB: 64, Time: 1, Threads: 1} }

func TestArgon2ParamsNormalized(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		in   Argon2Params
		want Argon2Params
	}{
		{"zero", Argon2Params{}, Argon2Params{MemoryKiB: 8, Time: 1, Threads: 1}},
		{"memory below threads floor", Argon2Params{MemoryKiB: 10, Time: 2, Threads: 4}, Argon2Params{MemoryKiB: 32, Time: 2, Threads: 4}},
		{"valid unchanged", testParams(), testParams()},
	}
	for _, tc := range tests {
		if got := tc.in.normalized(); got != tc.want {
			t.Errorf("%s: normalized() = %+v, want %+v", tc.name, got, tc.want)
		}
	}
}

func TestLimiterBoundsConcurrency(t *testing.T) {
	t.Parallel()
	l := NewLimiter(1)
	l.slots <- struct{}{} // occupy the only slot
	done := make(chan []byte, 1)
	go func() { done <- l.derive([]byte("pw"), []byte("saltsalt"), testParams(), 32) }()
	select {
	case <-done:
		t.Fatal("derive ran while the limiter was full")
	case <-time.After(50 * time.Millisecond):
	}
	<-l.slots
	select {
	case key := <-done:
		if len(key) != 32 {
			t.Fatalf("derive returned %d bytes, want 32", len(key))
		}
	case <-time.After(10 * time.Second):
		t.Fatal("derive did not run after a slot was freed")
	}
}

func TestLimiterOptions(t *testing.T) {
	t.Parallel()
	if got := cap(NewLimiter(0).slots); got != 1 {
		t.Errorf("NewLimiter(0) has %d slots, want 1", got)
	}
	if got := cap(NewPasswordHasher(testParams()).limiter.slots); got != DefaultMaxConcurrentDerivations {
		t.Errorf("default limiter has %d slots, want %d", got, DefaultMaxConcurrentDerivations)
	}
	shared := NewLimiter(3)
	h := NewPasswordHasher(testParams(), WithLimiter(shared))
	k := NewKeyManager(testParams(), WithLimiter(shared))
	if h.limiter != shared || k.limiter != shared {
		t.Error("WithLimiter did not share the limiter")
	}
	if got := cap(NewKeyManager(testParams(), WithMaxConcurrent(5)).limiter.slots); got != 5 {
		t.Errorf("WithMaxConcurrent(5) gave %d slots", got)
	}
	if NewKeyManager(testParams(), WithLimiter(nil), nil).limiter == nil {
		t.Error("nil options removed the default limiter")
	}
}

func TestNilLimiterDoesNotLimit(t *testing.T) {
	t.Parallel()
	var l *Limiter
	if got := l.derive([]byte("pw"), []byte("saltsalt"), Argon2Params{}, 16); len(got) != 16 {
		t.Fatalf("derive returned %d bytes, want 16", len(got))
	}
}
