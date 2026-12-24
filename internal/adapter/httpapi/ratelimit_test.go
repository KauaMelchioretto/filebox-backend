package httpapi_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/KauaMelchioretto/filebox-backend/internal/adapter/httpapi"
	"github.com/KauaMelchioretto/filebox-backend/internal/adapter/ratelimit"
)

const (
	allowedOrigin = "https://app.example"
	otherOrigin   = "https://evil.example"
)

// newLimitedHandler allows burst requests per client; the clock is frozen, so nothing refills.
// The tests only reach routes that answer before using a service.
func newLimitedHandler(burst int) http.Handler {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	limiter := ratelimit.New(ratelimit.Config{
		Rate: 1, Burst: burst, AuthRate: 1, AuthBurst: burst,
		Now: func() time.Time { return now },
	})
	return httpapi.NewHandler(httpapi.Deps{
		CORSOrigins: []string{allowedOrigin},
		RateLimit:   limiter.Middleware,
	})
}

func send(h http.Handler, method, path string, hdr map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, nil)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func wantStatus(t *testing.T, rec *httptest.ResponseRecorder, want int) {
	t.Helper()
	if rec.Code != want {
		t.Fatalf("status = %d, want %d: %s", rec.Code, want, rec.Body)
	}
}

func TestRateLimitedResponseCORS(t *testing.T) {
	tests := []struct {
		name, origin, wantAllow string
	}{
		{"allowed origin", allowedOrigin, allowedOrigin},
		{"other origin", otherOrigin, ""},
		{"no origin", "", ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := newLimitedHandler(1)
			hdr := map[string]string{}
			if tc.origin != "" {
				hdr["Origin"] = tc.origin
			}
			wantStatus(t, send(h, http.MethodGet, "/v1/documents", hdr), http.StatusUnauthorized)

			rec := send(h, http.MethodGet, "/v1/documents", hdr)
			wantStatus(t, rec, http.StatusTooManyRequests)
			if got := rec.Header().Get("Retry-After"); got != "1" {
				t.Errorf("Retry-After = %q, want 1", got)
			}
			if got := rec.Header().Get("Access-Control-Allow-Origin"); got != tc.wantAllow {
				t.Errorf("Access-Control-Allow-Origin = %q, want %q", got, tc.wantAllow)
			}
			exposed := strings.Contains(rec.Header().Get("Access-Control-Expose-Headers"), "Retry-After")
			if want := tc.wantAllow != ""; exposed != want {
				t.Errorf("Retry-After exposed = %v, want %v", exposed, want)
			}
		})
	}
}

func TestPreflightWithExhaustedLimit(t *testing.T) {
	h := newLimitedHandler(1)
	wantStatus(t, send(h, http.MethodGet, "/v1/documents", nil), http.StatusUnauthorized)
	wantStatus(t, send(h, http.MethodGet, "/v1/documents", nil), http.StatusTooManyRequests)

	rec := send(h, http.MethodOptions, "/v1/documents", map[string]string{
		"Origin": allowedOrigin, "Access-Control-Request-Method": http.MethodPost,
	})
	wantStatus(t, rec, http.StatusNoContent)
	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != allowedOrigin {
		t.Errorf("Access-Control-Allow-Origin = %q, want %q", got, allowedOrigin)
	}
	if got := rec.Header().Get("Access-Control-Allow-Methods"); !strings.Contains(got, http.MethodPost) {
		t.Errorf("Access-Control-Allow-Methods = %q, want POST in it", got)
	}
}

func TestPreflightDoesNotConsumeLimit(t *testing.T) {
	h := newLimitedHandler(1)
	for range 5 {
		wantStatus(t, send(h, http.MethodOptions, "/v1/documents", map[string]string{
			"Origin": allowedOrigin, "Access-Control-Request-Method": http.MethodGet,
		}), http.StatusNoContent)
	}
	wantStatus(t, send(h, http.MethodGet, "/v1/documents", nil), http.StatusUnauthorized)
}

// An OPTIONS that is not a valid preflight must not dodge the limit.
func TestOtherOptionsConsumeLimit(t *testing.T) {
	tests := []struct {
		name string
		hdr  map[string]string
	}{
		{"no CORS headers", nil},
		{"allowed origin without requested method", map[string]string{"Origin": allowedOrigin}},
		{"requested method without origin", map[string]string{"Access-Control-Request-Method": "GET"}},
		{"preflight from another origin", map[string]string{
			"Origin": otherOrigin, "Access-Control-Request-Method": "GET",
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := newLimitedHandler(1)
			wantStatus(t, send(h, http.MethodOptions, "/v1/documents", tc.hdr), http.StatusMethodNotAllowed)
			wantStatus(t, send(h, http.MethodOptions, "/v1/documents", tc.hdr), http.StatusTooManyRequests)
		})
	}
}
