package ratelimit

import (
	"net/http"
	"testing"
	"time"
)

func TestSecondFactorClass(t *testing.T) {
	_, h, clk := newTestLimiter(Config{Rate: 100, Burst: 100, AuthRate: 1, AuthBurst: 1})
	const remote = "203.0.113.9:1000"
	paths := []string{
		"/v1/auth/mfa/verify", "/v1/auth/mfa/enroll/start", "/v1/auth/mfa/enroll/confirm", "/v1/auth/reauthenticate",
	}
	post := func(path string, want int) {
		t.Helper()
		if rec := do(h, http.MethodPost, path, remote, ""); rec.Code != want {
			t.Fatalf("POST %s: %d, want %d", path, rec.Code, want)
		}
	}
	// The four routes share one bucket of 10, whatever the burst of the login class is.
	for i := range 10 {
		post(paths[i%len(paths)], http.StatusOK)
	}
	for _, p := range paths {
		post(p, http.StatusTooManyRequests)
	}
	post("/v1/auth/login", http.StatusOK) // its own bucket, still full
	post("/v1/auth/login", http.StatusTooManyRequests)
	post("/v1/me/mfa/reminder/snooze", http.StatusOK)

	clk.Advance(time.Second) // same rate as the login class
	post("/v1/auth/mfa/verify", http.StatusOK)
	post("/v1/auth/mfa/verify", http.StatusTooManyRequests)
	if rec := do(h, http.MethodPost, "/v1/auth/mfa/verify", "203.0.113.10:1000", ""); rec.Code != http.StatusOK {
		t.Fatalf("other client: %d", rec.Code)
	}
}
