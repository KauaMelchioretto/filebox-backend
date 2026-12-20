package httpapi_test

import (
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/KauaMelchioretto/filebox-backend/internal/adapter/conversion"
)

// Exercise the same child-process boundary as cmd/filebox.
func TestMain(m *testing.M) {
	if len(os.Args) == 3 && os.Args[1] == "convert" {
		os.Exit(conversion.RunCodec(os.Args[2], os.Stdin, os.Stdout))
	}
	os.Exit(m.Run())
}

type conversionJob struct {
	ID, Status string
	Output     string `json:"output_document_id"`
	Code       string `json:"error_code"`
	Started    string `json:"started_at"`
	Finished   string `json:"finished_at"`
}

func (c client) waitConversion(token, id string) conversionJob {
	c.t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		var j conversionJob
		c.json("GET", "/v1/conversions/"+id, token, nil, 200, &j)
		switch j.Status {
		case "succeeded", "failed":
			if j.Started == "" || j.Finished == "" {
				c.t.Fatalf("missing timestamps: %+v", j)
			}
			return j
		case "running", "queued":
			time.Sleep(5 * time.Millisecond)
		default:
			c.t.Fatalf("invalid status: %+v", j)
		}
	}
	c.t.Fatal("conversion did not finish")
	return conversionJob{}
}

func TestDOCXConversionNotConfigured(t *testing.T) {
	c := client{t, newServer(t).URL}
	token := c.signIn(adminNick, adminPassword)
	resp, b := c.do("POST", "/v1/documents?name=report.DOCX", token, strings.NewReader("document"), nil)
	var doc struct{ ID string }
	if resp.StatusCode != 201 || json.Unmarshal(b, &doc) != nil {
		t.Fatalf("upload: %d %s", resp.StatusCode, b)
	}
	route := "/v1/documents/" + doc.ID + "/conversions"
	var targets struct {
		Targets []string
		Reason  string `json:"unavailable_reason"`
	}
	c.json("GET", route, token, nil, 200, &targets)
	if targets.Targets == nil || len(targets.Targets) != 0 || targets.Reason != "converter_not_configured" {
		t.Fatalf("unexpected targets: %+v", targets)
	}
	var problem struct{ Code string }
	c.json("POST", route, token, map[string]string{"target_format": "pdf"}, 422, &problem)
	if problem.Code != "converter_not_configured" {
		t.Fatalf("unexpected problem: %+v", problem)
	}
	c.json("POST", route, token, map[string]string{"target_format": "html"}, 422, &problem)
	if problem.Code != "unsupported_conversion" {
		t.Fatalf("unexpected problem: %+v", problem)
	}
}

func TestConversions(t *testing.T) {
	c := client{t, newServer(t).URL}
	admin := c.signIn(adminNick, adminPassword)
	_, code := c.invite(admin)
	var user struct{ ID string }
	c.json("POST", "/v1/auth/register", "", map[string]string{"nickname": "alice", "password": "secret123", "invite_code": code}, 201, &user)
	token := c.signIn("alice", "secret123")
	upload := func(name, text string) string {
		resp, b := c.do("POST", "/v1/documents?name="+name, token, strings.NewReader(text), nil)
		var doc struct{ ID string }
		if resp.StatusCode != 201 || json.Unmarshal(b, &doc) != nil {
			t.Fatalf("upload: %d %s", resp.StatusCode, b)
		}
		return "/v1/documents/" + doc.ID
	}
	original := "# Título\n\n**Texto**"
	path := upload("notes.MD", original)
	route := path + "/conversions"
	in := map[string]string{"target_format": "html"}
	var targets struct {
		Targets []string
		Reason  string `json:"unavailable_reason"`
	}
	c.json("GET", route, "", nil, 401, nil)
	c.json("GET", route, admin, nil, 404, nil)
	c.json("POST", route, admin, in, 404, nil)
	c.json("GET", route, token, nil, 200, &targets)
	if strings.Join(targets.Targets, ",") != "html" {
		t.Fatal(targets)
	}
	c.json("POST", route, token, map[string]string{"target_format": "pdf"}, 422, nil)
	c.json("POST", route, token, map[string]string{"bad": "html"}, 400, nil)
	var j conversionJob
	c.json("POST", route, token, in, 202, &j)
	if j.Status != "queued" || j.ID == "" || j.Output != "" {
		t.Fatal(j)
	}
	c.json("GET", "/v1/conversions/"+j.ID, admin, nil, 404, nil)
	got := c.waitConversion(token, j.ID)
	output := "/v1/documents/" + got.Output
	if got.Status != "succeeded" || got.Output == "" || output == path {
		t.Fatal(got)
	}
	c.json("GET", output+"/content", admin, nil, 404, nil)
	resp, b := c.do("GET", output+"/content", token, nil, nil)
	if resp.StatusCode != 200 || !strings.Contains(string(b), "<strong>Texto</strong>") || !strings.Contains(resp.Header.Get("Content-Disposition"), "notes.html") {
		t.Fatalf("output: %v %s", resp, b)
	}
	resp, b = c.do("GET", path+"/content", token, nil, nil)
	if resp.StatusCode != 200 || string(b) != original {
		t.Fatalf("original: %s", b)
	}

	invalid := upload("bad.jpg", "secret data")
	c.json("POST", invalid+"/conversions", token, map[string]string{"target_format": "png"}, 202, &j)
	if failed := c.waitConversion(token, j.ID); failed.Code != "invalid_file" || failed.Output != "" {
		t.Fatal(failed)
	}
	c.json("GET", "/v1/documents/"+j.ID, token, nil, 404, nil)
	big := upload("big.md", strings.Repeat("z", 256<<10+1))
	c.json("GET", big+"/conversions", token, nil, 200, &targets)
	if len(targets.Targets) != 0 || targets.Reason != "" {
		t.Fatal(targets)
	}
	c.json("POST", big+"/conversions", token, in, 413, nil)
	c.json("PATCH", "/v1/admin/users/"+user.ID, admin, map[string]int{"max_documents": 4}, 200, nil)
	c.json("POST", route, token, in, 202, &j)
	if failed := c.waitConversion(token, j.ID); failed.Code != "quota_exceeded" || failed.Output != "" {
		t.Fatal(failed)
	}
	var list struct{ Items []struct{ ID string } }
	c.json("GET", "/v1/documents", token, nil, 200, &list)
	if len(list.Items) != 4 {
		t.Fatalf("unexpected documents: %v", list)
	}
}

func TestDirectConversion(t *testing.T) {
	c := client{t, newServer(t).URL}
	token := c.signIn(adminNick, adminPassword)

	var formats struct {
		Formats []struct {
			Source, Target string
			Max            int64 `json:"max_bytes"`
			Available      bool
		}
	}
	c.json("GET", "/v1/convert/formats", "", nil, 401, nil)
	c.json("GET", "/v1/convert/formats", token, nil, 200, &formats)
	got := map[string]bool{}
	for _, f := range formats.Formats {
		got[f.Source+">"+f.Target] = f.Available
	}
	if len(formats.Formats) != 7 || !got["md>html"] || got["docx>pdf"] {
		t.Fatalf("unexpected formats: %+v", formats)
	}

	convert := func(name, target, body string) (*http.Response, []byte) {
		q := url.Values{"name": {name}, "target": {target}}
		return c.do("POST", "/v1/convert?"+q.Encode(), token, strings.NewReader(body), nil)
	}
	resp, b := convert("notas.MD", "html", "**Texto** <script>alert(1)</script>")
	if resp.StatusCode != 200 || !strings.Contains(string(b), "<strong>Texto</strong>") || strings.Contains(string(b), "<script>") ||
		!strings.Contains(resp.Header.Get("Content-Disposition"), "notas.html") || resp.Header.Get("Content-Type") != "application/octet-stream" {
		t.Fatalf("convert: %d %v %s", resp.StatusCode, resp.Header, b)
	}
	var list struct{ Items []struct{ ID string } }
	c.json("GET", "/v1/documents", token, nil, 200, &list)
	if len(list.Items) != 0 {
		t.Fatalf("direct conversion stored documents: %v", list)
	}

	problem := func(resp *http.Response, b []byte, status int, code string) {
		t.Helper()
		var p struct{ Code string }
		if resp.StatusCode != status || json.Unmarshal(b, &p) != nil || p.Code != code {
			t.Fatalf("want %d %s, got %d %s", status, code, resp.StatusCode, b)
		}
	}
	resp, b = c.do("POST", "/v1/convert?name=a.md&target=html", "", strings.NewReader("x"), nil)
	problem(resp, b, 401, "unauthorized")
	resp, b = convert("a.md", "pdf", "x")
	problem(resp, b, 422, "unsupported_conversion")
	resp, b = convert("a.exe", "pdf", "x")
	problem(resp, b, 422, "unsupported_conversion")
	resp, b = convert("a.docx", "pdf", "x")
	problem(resp, b, 422, "converter_not_configured")
	resp, b = convert("", "html", "x")
	problem(resp, b, 400, "invalid_request")
	resp, b = convert("a.md", "html", strings.Repeat("z", 256<<10+1))
	problem(resp, b, 413, "payload_too_large")
	resp, b = convert("a.png", "jpeg", "not a png")
	problem(resp, b, 422, "invalid_file")
	resp, b = convert("a.md", "html", "")
	problem(resp, b, 422, "invalid_file")
}
