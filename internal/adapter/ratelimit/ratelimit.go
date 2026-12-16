// Package ratelimit provides a per-client-IP token bucket HTTP middleware.
//
// Each client IP gets two independent buckets: one for normal routes and a
// stricter one for the authentication routes (POST /v1/auth/login,
// POST /v1/auth/register and POST /v1/auth/recover). IPv6 clients are grouped by /64 so a single host
// cannot dodge the limit by rotating addresses inside its prefix. The
// X-Forwarded-For header is honoured only when the TCP peer is a configured
// trusted proxy, otherwise it is ignored to prevent spoofing.
package ratelimit

import (
	"math"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// idleTTL is how long a full bucket must stay unused before Sweep drops it.
	idleTTL = 10 * time.Minute
	// defaultMaxEntries bounds the bucket map to avoid memory exhaustion.
	defaultMaxEntries = 100_000

	problemBody = `{"type":"about:blank","title":"Too Many Requests","status":429,` +
		`"code":"too_many_requests","detail":"rate limit exceeded"}`
)

// Config configures a Limiter.
type Config struct {
	// Rate is the refill rate in tokens per second for normal routes.
	// A value <= 0 disables limiting for the class.
	Rate float64
	// Burst is the bucket capacity for normal routes.
	Burst int
	// AuthRate is the refill rate in tokens per second for auth routes.
	// A value <= 0 disables limiting for the class.
	AuthRate float64
	// AuthBurst is the bucket capacity for auth routes.
	AuthBurst int
	// TrustedProxies lists remote addresses whose X-Forwarded-For is honoured.
	TrustedProxies []netip.Prefix
	// Now returns the current time; nil means time.Now.
	Now func() time.Time
}

type bucketKey struct {
	client string
	auth   bool
}

type bucket struct {
	tokens float64
	last   time.Time
}

// Limiter is a per-IP token bucket rate limiter. It is safe for concurrent use.
type Limiter struct {
	cfg        Config
	now        func() time.Time
	maxEntries int

	mu      sync.Mutex
	buckets map[bucketKey]*bucket
}

// New returns a Limiter configured by cfg.
func New(cfg Config) *Limiter {
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	return &Limiter{
		cfg:        cfg,
		now:        now,
		maxEntries: defaultMaxEntries,
		buckets:    make(map[bucketKey]*bucket),
	}
}

// Middleware wraps next, answering 429 when the client exceeds its budget.
func (l *Limiter) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" || r.URL.Path == "/readyz" {
			next.ServeHTTP(w, r)
			return
		}
		auth := isAuthRoute(r)
		rate, burst := l.cfg.Rate, l.cfg.Burst
		if auth {
			rate, burst = l.cfg.AuthRate, l.cfg.AuthBurst
		}
		if rate <= 0 {
			next.ServeHTTP(w, r)
			return
		}
		key := bucketKey{client: l.clientKey(r), auth: auth}
		if ok, retry := l.allow(key, rate, burst); !ok {
			writeLimited(w, retry)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// Sweep drops buckets that are full and have been unused for at least ten
// minutes. It is meant to be called periodically.
func (l *Limiter) Sweep() {
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()
	for k, b := range l.buckets {
		idle := now.Sub(b.last)
		if idle < idleTTL {
			continue
		}
		rate, burst := l.classParams(k.auth)
		if rate <= 0 || b.tokens+idle.Seconds()*rate >= float64(burst) {
			delete(l.buckets, k)
		}
	}
}

func (l *Limiter) classParams(auth bool) (float64, int) {
	if auth {
		return l.cfg.AuthRate, l.cfg.AuthBurst
	}
	return l.cfg.Rate, l.cfg.Burst
}

// allow consumes one token from the bucket for key. When the bucket is empty
// it reports how long until a token is available.
func (l *Limiter) allow(key bucketKey, rate float64, burst int) (bool, time.Duration) {
	capacity := float64(max(burst, 1))
	now := l.now()

	l.mu.Lock()
	defer l.mu.Unlock()

	b, ok := l.buckets[key]
	if !ok {
		if len(l.buckets) >= l.maxEntries {
			l.evictOldest()
		}
		b = &bucket{tokens: capacity, last: now}
		l.buckets[key] = b
	} else if elapsed := now.Sub(b.last); elapsed > 0 {
		b.tokens = math.Min(capacity, b.tokens+elapsed.Seconds()*rate)
		b.last = now
	}

	if b.tokens >= 1 {
		b.tokens--
		return true, 0
	}
	wait := time.Duration((1 - b.tokens) / rate * float64(time.Second))
	return false, wait
}

// evictOldest removes the least recently used bucket. The caller holds l.mu.
func (l *Limiter) evictOldest() {
	var (
		oldestKey bucketKey
		oldest    time.Time
		found     bool
	)
	for k, b := range l.buckets {
		if !found || b.last.Before(oldest) {
			oldestKey, oldest, found = k, b.last, true
		}
	}
	if found {
		delete(l.buckets, oldestKey)
	}
}

func isAuthRoute(r *http.Request) bool {
	if r.Method != http.MethodPost {
		return false
	}
	switch r.URL.Path {
	case "/v1/auth/login", "/v1/auth/register", "/v1/auth/recover":
		return true
	}
	return false
}

func writeLimited(w http.ResponseWriter, wait time.Duration) {
	secs := int(math.Ceil(wait.Seconds()))
	if secs < 1 {
		secs = 1
	}
	h := w.Header()
	h.Set("Retry-After", strconv.Itoa(secs))
	h.Set("Content-Type", "application/problem+json")
	w.WriteHeader(http.StatusTooManyRequests)
	_, _ = w.Write([]byte(problemBody))
}

// clientKey returns the bucket identity of the request's client.
func (l *Limiter) clientKey(r *http.Request) string {
	remote, ok := parseRemote(r.RemoteAddr)
	if !ok {
		return r.RemoteAddr
	}
	if l.isTrusted(remote) {
		if ip, ok := l.forwardedClient(r); ok {
			return normalize(ip)
		}
	}
	return normalize(remote)
}

// forwardedClient returns the right-most X-Forwarded-For entry that is not a
// trusted proxy. It reports false when the header is absent or malformed.
func (l *Limiter) forwardedClient(r *http.Request) (netip.Addr, bool) {
	values := r.Header.Values("X-Forwarded-For")
	if len(values) == 0 {
		return netip.Addr{}, false
	}
	parts := strings.Split(strings.Join(values, ","), ",")
	for i := len(parts) - 1; i >= 0; i-- {
		ip, err := netip.ParseAddr(strings.TrimSpace(parts[i]))
		if err != nil {
			return netip.Addr{}, false
		}
		if l.isTrusted(ip) {
			continue
		}
		return ip, true
	}
	return netip.Addr{}, false
}

func (l *Limiter) isTrusted(ip netip.Addr) bool {
	ip = ip.Unmap().WithZone("")
	for _, p := range l.cfg.TrustedProxies {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

func parseRemote(addr string) (netip.Addr, bool) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, false
	}
	return ip, true
}

// normalize canonicalises ip: IPv4-mapped addresses become IPv4 and IPv6
// addresses are masked to their /64.
func normalize(ip netip.Addr) string {
	ip = ip.Unmap().WithZone("")
	if ip.Is6() {
		p, err := ip.Prefix(64)
		if err == nil {
			return p.String()
		}
	}
	return ip.String()
}
