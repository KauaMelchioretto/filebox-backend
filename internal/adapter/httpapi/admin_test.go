package httpapi_test

import (
	"bytes"
	"encoding/json"
	"testing"
)

func TestAdminAPI(t *testing.T) {
	c := client{t: t, base: newServer(t).URL}
	admin := c.signIn(adminNick, adminPassword)
	invID, code := c.invite(admin)
	revokedID, revokedCode := c.invite(admin)
	c.json("DELETE", "/v1/admin/invites/"+revokedID, admin, nil, 204, nil)

	reg := func(code string) map[string]string {
		return map[string]string{"nickname": "alice", "password": "correct horse", "invite_code": code}
	}
	problem := func(method, path, token string, in any, status int, wantCode string) {
		t.Helper()
		var p struct {
			Code string `json:"code"`
		}
		c.json(method, path, token, in, status, &p)
		if p.Code != wantCode {
			t.Fatalf("%s %s: code %q, want %q", method, path, p.Code, wantCode)
		}
	}
	problem("POST", "/v1/auth/register", "", map[string]string{"nickname": "alice", "password": "correct horse"}, 400, "invalid_invite")
	problem("POST", "/v1/auth/register", "", reg("AAAA"), 400, "invalid_invite")
	problem("POST", "/v1/auth/register", "", reg(revokedCode), 400, "invalid_invite")
	c.json("POST", "/v1/auth/register", "", reg(code), 201, nil)
	problem("POST", "/v1/auth/register", "", map[string]string{"nickname": "bob", "password": "correct horse", "invite_code": code}, 400, "invalid_invite")
	user := c.signIn("alice", "correct horse")

	var me struct {
		ID           string `json:"id"`
		Role         string `json:"role"`
		MaxDocuments *int   `json:"max_documents"`
	}
	c.json("GET", "/v1/me", user, nil, 200, &me)
	if me.Role != "user" || me.MaxDocuments == nil || *me.MaxDocuments != 10 {
		t.Fatalf("user me = %+v", me)
	}
	var adminMe struct {
		Role         string `json:"role"`
		MaxDocuments *int   `json:"max_documents"`
	}
	c.json("GET", "/v1/me", admin, nil, 200, &adminMe)
	if adminMe.Role != "admin" || adminMe.MaxDocuments != nil {
		t.Fatalf("admin me = %+v", adminMe)
	}

	userPath := "/v1/admin/users/" + me.ID
	endpoints := []struct {
		method, path string
		body         any
	}{
		{"POST", "/v1/admin/invites", map[string]int{}},
		{"GET", "/v1/admin/invites", nil},
		{"DELETE", "/v1/admin/invites/" + invID, nil},
		{"GET", "/v1/admin/users", nil},
		{"PATCH", userPath, map[string]any{"max_documents": 1}},
	}
	for _, ep := range endpoints {
		problem(ep.method, ep.path, "", ep.body, 401, "unauthorized")
		problem(ep.method, ep.path, user, ep.body, 403, "forbidden")
	}

	var invites struct {
		Items []struct {
			ID        string  `json:"id"`
			UsedBy    *string `json:"used_by_nickname"`
			RevokedAt *string `json:"revoked_at"`
		} `json:"items"`
	}
	c.json("GET", "/v1/admin/invites", admin, nil, 200, &invites)
	if len(invites.Items) != 2 {
		t.Fatalf("invites = %+v", invites)
	}
	for _, it := range invites.Items {
		if it.ID == invID && (it.UsedBy == nil || *it.UsedBy != "alice") || it.ID == revokedID && it.RevokedAt == nil {
			t.Fatalf("invite %+v", it)
		}
	}
	problem("POST", "/v1/admin/invites", admin, map[string]int{"expires_in_hours": 721}, 400, "invalid_request")
	problem("DELETE", "/v1/admin/invites/00000000-0000-4000-8000-000000000000", admin, nil, 404, "not_found")

	var item struct {
		Nickname     string `json:"nickname"`
		Role         string `json:"role"`
		Documents    int64  `json:"documents"`
		MaxDocuments *int   `json:"max_documents"`
	}
	c.json("PATCH", userPath, admin, map[string]any{"max_documents": 1}, 200, &item)
	if item.Nickname != "alice" || item.MaxDocuments == nil || *item.MaxDocuments != 1 {
		t.Fatalf("patched = %+v", item)
	}
	upload := func() int {
		resp, _ := c.do("POST", "/v1/documents?name=a.txt", user, bytes.NewReader([]byte("hi")), nil)
		return resp.StatusCode
	}
	if s := upload(); s != 201 {
		t.Fatalf("first upload: %d", s)
	}
	if s := upload(); s != 507 {
		t.Fatalf("upload over the limit: %d, want 507", s)
	}
	c.json("PATCH", userPath, admin, map[string]any{"max_documents": nil}, 200, &item)
	if item.MaxDocuments != nil || item.Documents != 1 {
		t.Fatalf("reset = %+v", item)
	}
	problem("PATCH", userPath, admin, map[string]any{"max_documents": -1}, 400, "invalid_request")
	problem("PATCH", userPath, admin, map[string]any{}, 400, "invalid_request")
	problem("PATCH", "/v1/admin/users/00000000-0000-4000-8000-000000000000", admin, map[string]any{"max_documents": 2}, 404, "not_found")

	var users struct {
		Items []json.RawMessage `json:"items"`
	}
	c.json("GET", "/v1/admin/users", admin, nil, 200, &users)
	if len(users.Items) != 2 {
		t.Fatalf("users = %s", users.Items)
	}
}
