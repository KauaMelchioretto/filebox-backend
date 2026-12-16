package httpapi_test

import (
	"bytes"
	"encoding/json"
	"testing"
)

// TestRecoveryPasswordAndDedupEndpoints covers every new route and status of v0.3.
func TestRecoveryPasswordAndDedupEndpoints(t *testing.T) {
	c := client{t: t, base: newServer(t).URL}
	admin := c.signIn(adminNick, adminPassword)
	_, code := c.invite(admin)

	var reg struct {
		ID          string `json:"id"`
		RecoveryKey string `json:"recovery_key"`
	}
	c.json("POST", "/v1/auth/register", "", map[string]string{"nickname": "carol", "password": "first password", "invite_code": code}, 201, &reg)
	if len(reg.RecoveryKey) != 58 {
		t.Fatalf("recovery_key = %q", reg.RecoveryKey)
	}
	tok := c.signIn("carol", "first password")
	other := c.signIn("carol", "first password")

	// Same content twice: the second upload is deduplicated and both download.
	upload := func(name string) map[string]any {
		t.Helper()
		resp, b := c.do("POST", "/v1/documents?name="+name, tok, bytes.NewReader([]byte("same bytes, same blob")), nil)
		if resp.StatusCode != 201 {
			t.Fatalf("upload %s: %d %s", name, resp.StatusCode, b)
		}
		var d map[string]any
		if err := json.Unmarshal(b, &d); err != nil {
			t.Fatal(err)
		}
		return d
	}
	d1, d2 := upload("a.txt"), upload("b.txt")
	if d1["deduplicated"] != false || d2["deduplicated"] != true {
		t.Fatalf("deduplicated: %v, %v", d1["deduplicated"], d2["deduplicated"])
	}
	get := func(token string, id any) {
		t.Helper()
		resp, b := c.do("GET", "/v1/documents/"+id.(string)+"/content", token, nil, nil)
		if resp.StatusCode != 200 || string(b) != "same bytes, same blob" {
			t.Fatalf("download %v: %d %q", id, resp.StatusCode, b)
		}
	}
	get(tok, d1["id"])
	get(tok, d2["id"])

	// Password change.
	c.json("POST", "/v1/me/password", tok, map[string]string{"current_password": "wrong password", "new_password": "second password"}, 401, nil)
	c.json("POST", "/v1/me/password", tok, map[string]string{"current_password": "first password", "new_password": "short"}, 400, nil)
	c.json("POST", "/v1/me/password", tok, map[string]string{"current_password": "first password", "new_password": "second password"}, 204, nil)
	c.json("GET", "/v1/me", tok, nil, 200, nil)
	c.json("GET", "/v1/me", other, nil, 401, nil)
	c.json("POST", "/v1/auth/login", "", map[string]string{"nickname": "carol", "password": "first password"}, 401, nil)
	tok = c.signIn("carol", "second password")
	get(tok, d1["id"])

	// Recovery-key regeneration.
	c.json("POST", "/v1/me/recovery-key", tok, map[string]string{"password": "wrong password"}, 401, nil)
	var fresh struct {
		RecoveryKey string `json:"recovery_key"`
	}
	c.json("POST", "/v1/me/recovery-key", tok, map[string]string{"password": "second password"}, 201, &fresh)
	c.json("POST", "/v1/me/recovery-key", "", map[string]string{"password": "second password"}, 401, nil)

	// Recovery: the replaced key fails, the fresh one works and rotates.
	c.json("POST", "/v1/auth/recover", "", map[string]string{"nickname": "carol", "recovery_key": reg.RecoveryKey, "new_password": "third password"}, 401, nil)
	c.json("POST", "/v1/auth/recover", "", map[string]string{"nickname": "carol", "recovery_key": fresh.RecoveryKey, "new_password": "short"}, 400, nil)
	var rotated struct {
		RecoveryKey string `json:"recovery_key"`
	}
	c.json("POST", "/v1/auth/recover", "", map[string]string{"nickname": "carol", "recovery_key": fresh.RecoveryKey, "new_password": "third password"}, 200, &rotated)
	if rotated.RecoveryKey == "" || rotated.RecoveryKey == fresh.RecoveryKey {
		t.Fatalf("recovery key not rotated: %q", rotated.RecoveryKey)
	}
	c.json("GET", "/v1/me", tok, nil, 401, nil)
	tok = c.signIn("carol", "third password")
	get(tok, d2["id"])

	// Deleting one deduplicated document keeps the other readable.
	c.json("DELETE", "/v1/documents/"+d1["id"].(string), tok, nil, 204, nil)
	get(tok, d2["id"])
	c.json("DELETE", "/v1/documents/"+d2["id"].(string), tok, nil, 204, nil)
	// (The lock-out of wrong recovery keys is covered in internal/app: this server runs
	// with MaxFailures 0.)
}
