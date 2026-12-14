package ratelimit

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"sync"
	"testing"
	"time"
)

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newClock() *fakeClock {
	return &fakeClock{t: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

var okHandler = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
	w.WriteHeader(http.StatusOK)
})

func do(h http.Handler, method, path, remote, xff string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, nil)
	req.RemoteAddr = remote
	if xff != "" {
		req.Header.Set("X-Forwarded-For", xff)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func newTestLimiter(cfg Config) (*Limiter, http.Handler, *fakeClock) {
	clk := newClock()
	cfg.Now = clk.Now
	l := New(cfg)
	return l, l.Middleware(okHandler), clk
}

func TestBurstThenLimited(t *testing.T) {
	tests := []struct {
		name      string
		rate      float64
		burst     int
		wantRetry string
	}{
		{"one per second", 1, 2, "1"},
		{"one per two seconds", 0.5, 2, "2"},
		{"fast rate rounds up to one", 100, 1, "1"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, h, _ := newTestLimiter(Config{Rate: tc.rate, Burst: tc.burst})
			for i := 0; i < tc.burst; i++ {
				if rec := do(h, http.MethodGet, "/v1/files", "203.0.113.1:1000", ""); rec.Code != http.StatusOK {
					t.Fatalf("request %d: status = %d, want 200", i, rec.Code)
				}
			}
			rec := do(h, http.MethodGet, "/v1/files", "203.0.113.1:1000", "")
			if rec.Code != http.StatusTooManyRequests {
				t.Fatalf("status = %d, want 429", rec.Code)
			}
			if got := rec.Header().Get("Retry-After"); got != tc.wantRetry {
				t.Errorf("Retry-After = %q, want %q", got, tc.wantRetry)
			}
			if got := rec.Header().Get("Content-Type"); got != "application/problem+json" {
				t.Errorf("Content-Type = %q", got)
			}
			const want = `{"type":"about:blank","title":"Too Many Requests","status":429,"code":"too_many_requests","detail":"rate limit exceeded"}`
			if got := rec.Body.String(); got != want {
				t.Errorf("body = %s, want %s", got, want)
			}
			if _, err := strconv.Atoi(rec.Header().Get("Retry-After")); err != nil {
				t.Errorf("Retry-After not whole seconds: %v", err)
			}
		})
	}
}

func TestRefillOverTime(t *testing.T) {
	_, h, clk := newTestLimiter(Config{Rate: 1, Burst: 1})
	const remote = "203.0.113.1:1000"

	if rec := do(h, http.MethodGet, "/v1/files", remote, ""); rec.Code != http.StatusOK {
		t.Fatalf("first: %d", rec.Code)
	}
	if rec := do(h, http.MethodGet, "/v1/files", remote, ""); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("second: %d", rec.Code)
	}
	clk.Advance(500 * time.Millisecond)
	if rec := do(h, http.MethodGet, "/v1/files", remote, ""); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("after 0.5s: %d, want 429", rec.Code)
	}
	clk.Advance(600 * time.Millisecond)
	if rec := do(h, http.MethodGet, "/v1/files", remote, ""); rec.Code != http.StatusOK {
		t.Fatalf("after refill: %d, want 200", rec.Code)
	}
}

func TestIndependentClients(t *testing.T) {
	_, h, _ := newTestLimiter(Config{Rate: 1, Burst: 1})
	if rec := do(h, http.MethodGet, "/x", "203.0.113.1:1", ""); rec.Code != http.StatusOK {
		t.Fatalf("a: %d", rec.Code)
	}
	if rec := do(h, http.MethodGet, "/x", "203.0.113.2:1", ""); rec.Code != http.StatusOK {
		t.Fatalf("b: %d", rec.Code)
	}
}

func TestAuthClassSeparateAndStricter(t *testing.T) {
	_, h, _ := newTestLimiter(Config{Rate: 10, Burst: 5, AuthRate: 1, AuthBurst: 2})
	const remote = "203.0.113.1:1000"

	tests := []struct {
		name   string
		method string
		path   string
		want   int
	}{
		{"login 1", http.MethodPost, "/v1/auth/login", 200},
		{"register 2", http.MethodPost, "/v1/auth/register", 200},
		{"login 3 limited", http.MethodPost, "/v1/auth/login", 429},
		{"normal route unaffected", http.MethodGet, "/v1/files", 200},
		{"GET on auth path is normal class", http.MethodGet, "/v1/auth/login", 200},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if rec := do(h, tc.method, tc.path, remote, ""); rec.Code != tc.want {
				t.Errorf("status = %d, want %d", rec.Code, tc.want)
			}
		})
	}
}

func TestHealthExempt(t *testing.T) {
	_, h, _ := newTestLimiter(Config{Rate: 1, Burst: 1})
	const remote = "203.0.113.1:1000"
	do(h, http.MethodGet, "/v1/files", remote, "") // exhaust
	for _, p := range []string{"/healthz", "/readyz"} {
		for i := 0; i < 5; i++ {
			if rec := do(h, http.MethodGet, p, remote, ""); rec.Code != http.StatusOK {
				t.Fatalf("%s #%d: %d, want 200", p, i, rec.Code)
			}
		}
	}
}

func TestForwardedFor(t *testing.T) {
	trusted := []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32"), netip.MustParsePrefix("10.0.0.0/8")}

	tests := []struct {
		name   string
		remote string
		xff    []string // header values for two requests from different "clients"
		// sameBucket reports whether the two requests share one bucket.
		sameBucket bool
	}{
		{"trusted proxy distinguishes clients", "127.0.0.1:5", []string{"198.51.100.1", "198.51.100.2"}, false},
		{"trusted proxy same client", "127.0.0.1:5", []string{"198.51.100.1", "198.51.100.1"}, true},
		{"right-most untrusted wins over spoofed left", "127.0.0.1:5", []string{"1.1.1.1, 198.51.100.1", "2.2.2.2, 198.51.100.1"}, true},
		{"trusted hops skipped", "127.0.0.1:5", []string{"198.51.100.1, 10.1.1.1", "198.51.100.2, 10.1.1.1"}, false},
		{"untrusted client spoof ignored", "203.0.113.9:5", []string{"198.51.100.1", "198.51.100.2"}, true},
		{"malformed xff falls back to remote", "127.0.0.1:5", []string{"garbage", "also-bad"}, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, h, _ := newTestLimiter(Config{Rate: 1, Burst: 1, TrustedProxies: trusted})
			first := do(h, http.MethodGet, "/x", tc.remote, tc.xff[0])
			if first.Code != http.StatusOK {
				t.Fatalf("first: %d", first.Code)
			}
			second := do(h, http.MethodGet, "/x", tc.remote, tc.xff[1])
			want := http.StatusOK
			if tc.sameBucket {
				want = http.StatusTooManyRequests
			}
			if second.Code != want {
				t.Errorf("second: %d, want %d", second.Code, want)
			}
		})
	}
}

func TestIPv6Grouping(t *testing.T) {
	tests := []struct {
		name       string
		a, b       string
		sameBucket bool
	}{
		{"same /64", "[2001:db8:1:2::1]:1", "[2001:db8:1:2:ffff::9]:1", true},
		{"different /64", "[2001:db8:1:2::1]:1", "[2001:db8:1:3::1]:1", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, h, _ := newTestLimiter(Config{Rate: 1, Burst: 1})
			if rec := do(h, http.MethodGet, "/x", tc.a, ""); rec.Code != http.StatusOK {
				t.Fatalf("first: %d", rec.Code)
			}
			want := http.StatusOK
			if tc.sameBucket {
				want = http.StatusTooManyRequests
			}
			if rec := do(h, http.MethodGet, "/x", tc.b, ""); rec.Code != want {
				t.Errorf("second: %d, want %d", rec.Code, want)
			}
		})
	}
}

func TestDisabledClass(t *testing.T) {
	tests := []struct {
		name string
		cfg  Config
		path string
		meth string
	}{
		{"normal disabled", Config{Rate: 0, Burst: 1, AuthRate: 1, AuthBurst: 1}, "/x", http.MethodGet},
		{"auth disabled", Config{Rate: 1, Burst: 1, AuthRate: -1, AuthBurst: 1}, "/v1/auth/login", http.MethodPost},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			l, h, _ := newTestLimiter(tc.cfg)
			for i := 0; i < 20; i++ {
				if rec := do(h, tc.meth, tc.path, "203.0.113.1:1", ""); rec.Code != http.StatusOK {
					t.Fatalf("request %d: %d, want 200", i, rec.Code)
				}
			}
			if n := len(l.buckets); n != 0 {
				t.Errorf("buckets = %d, want 0 for disabled class", n)
			}
		})
	}
}

func TestSweep(t *testing.T) {
	l, h, clk := newTestLimiter(Config{Rate: 1, Burst: 2})
	do(h, http.MethodGet, "/x", "203.0.113.1:1", "")
	clk.Advance(9 * time.Minute)
	do(h, http.MethodGet, "/x", "203.0.113.2:1", "")

	l.Sweep()
	if n := len(l.buckets); n != 2 {
		t.Fatalf("buckets after early sweep = %d, want 2", n)
	}

	clk.Advance(2 * time.Minute) // first idle 11m, second idle 2m
	l.Sweep()
	if n := len(l.buckets); n != 1 {
		t.Fatalf("buckets after sweep = %d, want 1", n)
	}

	clk.Advance(10 * time.Minute)
	l.Sweep()
	if n := len(l.buckets); n != 0 {
		t.Fatalf("buckets after final sweep = %d, want 0", n)
	}
}

func TestMapBounded(t *testing.T) {
	l, h, clk := newTestLimiter(Config{Rate: 1, Burst: 1})
	l.maxEntries = 3
	for i := 1; i <= 10; i++ {
		clk.Advance(time.Millisecond)
		do(h, http.MethodGet, "/x", "203.0.113."+strconv.Itoa(i)+":1", "")
		if n := len(l.buckets); n > 3 {
			t.Fatalf("buckets = %d, want <= 3", n)
		}
	}
}

func TestConcurrentRequests(t *testing.T) {
	const (
		burst   = 50
		workers = 20
		perWork = 20
	)
	_, h, _ := newTestLimiter(Config{Rate: 1, Burst: burst}) // clock frozen: no refill

	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		allowed int
	)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			n := 0
			for i := 0; i < perWork; i++ {
				if do(h, http.MethodGet, "/x", "203.0.113.1:1", "").Code == http.StatusOK {
					n++
				}
			}
			mu.Lock()
			allowed += n
			mu.Unlock()
		}()
	}
	wg.Wait()
	if allowed != burst {
		t.Errorf("allowed = %d, want exactly %d", allowed, burst)
	}
}
