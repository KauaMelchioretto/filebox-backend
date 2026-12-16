package ratelimit

import (
	"net/http"
	"testing"
)

func TestRecoverIsAuthClass(t *testing.T) {
	_, h, _ := newTestLimiter(Config{Rate: 100, Burst: 100, AuthRate: 1, AuthBurst: 1})
	const remote = "203.0.113.9:1000"

	if rec := do(h, http.MethodPost, "/v1/auth/recover", remote, ""); rec.Code != http.StatusOK {
		t.Fatalf("first recover: %d", rec.Code)
	}
	if rec := do(h, http.MethodPost, "/v1/auth/recover", remote, ""); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("second recover: %d, want 429 (auth class)", rec.Code)
	}
	// The same bucket covers login, and the normal class is untouched.
	if rec := do(h, http.MethodPost, "/v1/auth/login", remote, ""); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("login after recover: %d, want 429", rec.Code)
	}
	if rec := do(h, http.MethodPost, "/v1/me/password", remote, ""); rec.Code != http.StatusOK {
		t.Fatalf("normal route: %d", rec.Code)
	}
}
