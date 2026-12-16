package httpapi_test

import (
	"bytes"
	"testing"
)

// Regression: expires_in_hours was multiplied into a time.Duration without an overflow check,
// so a huge value could wrap around into the accepted 1-720 h range and create an invite.
func TestCreateInviteHoursOverflow(t *testing.T) {
	c := client{t: t, base: newServer(t).URL}
	admin := c.signIn(adminNick, adminPassword)
	cases := []struct {
		name   string
		hours  int64
		status int
	}{
		{name: "valid", hours: 24, status: 201},
		{name: "zero", hours: 0, status: 400},
		{name: "over 720", hours: 721, status: 400},
		{name: "first overflowing value", hours: 2562048, status: 400},
		{name: "wraps to 24 h", hours: 1<<51 + 24, status: 400},
		{name: "wraps negative", hours: -(1<<51 - 24), status: 400},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := client{t: t, base: c.base}
			c.json("POST", "/v1/admin/invites", admin, map[string]int64{"expires_in_hours": tc.hours}, tc.status, nil)
		})
	}
}

// The handler wipes its copy of the session DEK after each request; the session itself
// must keep working for later requests (uploads and downloads with the same token).
func TestSessionSurvivesRequests(t *testing.T) {
	c := client{t: t, base: newServer(t).URL}
	admin := c.signIn(adminNick, adminPassword)
	content := []byte("still readable after the previous request wiped its key copy")
	var doc struct {
		ID string `json:"id"`
	}
	resp, body := c.do("POST", "/v1/documents?name=a.txt", admin, bytes.NewReader(content), nil)
	if resp.StatusCode != 201 {
		t.Fatalf("upload: %d %s", resp.StatusCode, body)
	}
	c.json("GET", "/v1/documents", admin, nil, 200, nil)
	for range 2 {
		var list struct {
			Items []struct {
				ID string `json:"id"`
			} `json:"items"`
		}
		c.json("GET", "/v1/documents", admin, nil, 200, &list)
		if len(list.Items) != 1 {
			t.Fatalf("list = %+v", list)
		}
		doc.ID = list.Items[0].ID
		resp, got := c.do("GET", "/v1/documents/"+doc.ID+"/content", admin, nil, nil)
		if resp.StatusCode != 200 || !bytes.Equal(got, content) {
			t.Fatalf("download: %d %q", resp.StatusCode, got)
		}
	}
}
