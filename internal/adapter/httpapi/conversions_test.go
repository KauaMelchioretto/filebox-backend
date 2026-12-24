package httpapi_test

import (
	"archive/zip"
	"bytes"
	"encoding/csv"
	"encoding/json"
	"mime"
	"net/http"
	"net/url"
	"os"
	"slices"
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
	Sheet      *int
	Warnings   []string
	ID, Status string
	Output     string `json:"output_document_id"`
	Code       string `json:"error_code"`
	Started    string `json:"started_at"`
	Finished   string `json:"finished_at"`
}

func (c client) waitConversion(token, id string) conversionJob {
	c.t.Helper()
	// Every job starts a child process, which takes seconds with -race on a busy machine.
	return c.waitConversionWithin(token, id, time.Minute)
}

func (c client) waitConversionWithin(token, id string, timeout time.Duration) conversionJob {
	c.t.Helper()
	deadline := time.Now().Add(timeout)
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
	if len(formats.Formats) != 8 || !got["xlsx>csv"] || !got["csv>xlsx"] || !got["md>html"] || got["docx>pdf"] {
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

func httpWorkbook(t *testing.T, firstState, second string) []byte {
	t.Helper()
	var buf bytes.Buffer
	z := zip.NewWriter(&buf)
	const rel = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
	for part, body := range map[string]string{
		"_rels/.rels": `<Relationships><Relationship Id="w" Type="` + rel + `/officeDocument" Target="xl/workbook.xml"/></Relationships>`,
		"xl/workbook.xml": `<workbook xmlns:r="` + rel + `"><sheets>
 <sheet name="First" state="` + firstState + `" r:id="a"/>
 <sheet name="Segunda/ação" r:id="b"/>
 <sheet name="Secret" state="hidden" r:id="c"/>
 <sheet name="Chart" r:id="d"/>
 <sheet name="Private" state="veryHidden" r:id="e"/>
 </sheets></workbook>`,
		"xl/_rels/workbook.xml.rels": `<Relationships>
 <Relationship Id="b" Type="` + rel + `/worksheet" Target="b.xml"/>
 <Relationship Id="a" Type="` + rel + `/worksheet" Target="a.xml"/>
 <Relationship Id="c" Type="` + rel + `/worksheet" Target="c.xml"/>
 <Relationship Id="d" Type="` + rel + `/chartsheet" Target="d.xml"/>
 <Relationship Id="e" Type="` + rel + `/worksheet" Target="e.xml"/>
 </Relationships>`,
		"xl/a.xml": "malformed unselected sheet",
		"xl/b.xml": "<worksheet><sheetData>" + second + "</sheetData></worksheet>",
		"xl/c.xml": "private", "xl/e.xml": "private",
	} {
		w, err := z.Create(part)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = w.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestCSVSheetsHTTP(t *testing.T) {
	c := client{t, newServer(t).URL}
	admin := c.signIn(adminNick, adminPassword)
	_, invite := c.invite(admin)
	var user struct{ ID string }
	c.json("POST", "/v1/auth/register", "", map[string]string{"nickname": "alice", "password": "secret123", "invite_code": invite}, 201, &user)
	token := c.signIn("alice", "secret123")
	const row = `<row><c t="str"><v>Olá</v></c><c><f>2+3</f><v>5</v></c></row>`
	data := httpWorkbook(t, "visible", row)
	expected := []string{"formatting_lost", "formula_cached_values"}
	upload := func(data []byte) string {
		resp, b := c.do("POST", "/v1/documents?name=Plan.XLSX", token, bytes.NewReader(data), nil)
		var doc struct{ ID string }
		if resp.StatusCode != 201 || json.Unmarshal(b, &doc) != nil {
			t.Fatal(resp.StatusCode, string(b))
		}
		return "/v1/documents/" + doc.ID
	}
	doc := upload(data)
	c.json("GET", doc+"/sheets", admin, nil, 404, nil)
	c.json("GET", doc+"/sheets", "", nil, 401, nil)
	for _, stored := range []bool{true, false} {
		var resp *http.Response
		var b []byte
		if stored {
			resp, b = c.do("GET", doc+"/sheets", token, nil, nil)
		} else {
			resp, b = c.do("POST", "/v1/convert/sheets?name=Plan.xlsx", token, bytes.NewReader(data), nil)
		}
		var list struct {
			Sheets []struct {
				Index int
				Name  string
			}
			Hidden int `json:"hidden_sheets"`
		}
		if resp.StatusCode != 200 || json.Unmarshal(b, &list) != nil || list.Hidden != 2 || len(list.Sheets) != 2 || list.Sheets[0].Index != 0 || list.Sheets[1].Index != 1 || list.Sheets[1].Name != "Segunda/ação" || bytes.Contains(b, []byte("Secret")) {
			t.Fatal(resp.StatusCode, string(b))
		}
	}
	route := doc + "/conversions"
	c.json("POST", route, admin, map[string]any{"target_format": "csv", "sheet": 1}, 404, nil)
	for _, tc := range []struct {
		index int
		code  string
	}{
		{-1, "sheet_required"}, {2, "sheet_hidden"}, {3, "sheet_not_found"}, {4, "sheet_hidden"}, {8, "sheet_not_found"},
	} {
		var p struct{ Code string }
		req := map[string]any{"target_format": "csv"}
		if tc.index >= 0 {
			req["sheet"] = tc.index
		}
		c.json("POST", route, token, req, 422, &p)
		if p.Code != tc.code {
			t.Fatal(p)
		}
	}
	for _, bad := range []any{nil, -1, "1", 1.2} {
		c.json("POST", route, token, map[string]any{"target_format": "csv", "sheet": bad}, 400, nil)
	}
	var queued conversionJob
	c.json("POST", route, token, map[string]any{"target_format": "csv", "sheet": 1}, 202, &queued)
	if queued.Sheet == nil || *queued.Sheet != 1 {
		t.Fatal(queued)
	}
	// XLSX jobs start separate listing and conversion processes.
	got := c.waitConversionWithin(token, queued.ID, time.Minute)
	if got.Output != queued.ID || got.Sheet == nil || *got.Sheet != 1 || !slices.Equal(got.Warnings, expected) {
		t.Fatal(got)
	}
	output := "/v1/documents/" + got.Output
	c.json("GET", output+"/content", admin, nil, 404, nil)
	c.json("POST", output+"/conversions", token, map[string]any{"target_format": "xlsx", "sheet": 0}, 400, nil)
	var meta struct {
		Name string
		MIME string `json:"mime_type"`
	}
	c.json("GET", output, token, nil, 200, &meta)
	if meta.Name != "Plan - Segunda_ação.csv" || meta.MIME != "text/csv; charset=utf-8" {
		t.Fatal(meta)
	}
	direct := "/v1/convert?name=Plan.xlsx&target=csv"
	for _, stored := range []bool{true, false} {
		var resp *http.Response
		var b []byte
		if stored {
			resp, b = c.do("GET", output+"/content", token, nil, nil)
		} else {
			resp, b = c.do("POST", direct+"&sheet=1", token, bytes.NewReader(data), nil)
			if resp.Header.Get("X-Conversion-Warnings") != strings.Join(expected, ",") {
				t.Fatal(resp.Header, string(b))
			}
		}
		_, params, err := mime.ParseMediaType(resp.Header.Get("Content-Disposition"))
		rows, readErr := csv.NewReader(bytes.NewReader(b)).ReadAll()
		if resp.StatusCode != 200 || err != nil || params["filename"] != meta.Name || string(b) != "Olá,5\r\n" || readErr != nil || len(rows) != 1 || len(rows[0]) != 2 {
			t.Fatal(resp.Header, string(b), err, readErr)
		}
	}
	resp, b := c.do("GET", doc+"/content", token, nil, nil)
	if resp.StatusCode != 200 || !bytes.Equal(b, data) {
		t.Fatal("source changed")
	}
	single := httpWorkbook(t, "veryHidden", row)
	resp, b = c.do("POST", direct, token, bytes.NewReader(single), nil)
	if resp.StatusCode != 200 || !strings.Contains(resp.Header.Get("Content-Disposition"), "Plan.csv") {
		t.Fatal(resp.Header, string(b))
	}
	for _, tc := range []struct {
		url    string
		status int
		code   string
	}{
		{direct, 422, "sheet_required"}, {direct + "&sheet=2", 422, "sheet_hidden"}, {direct + "&sheet=9", 422, "sheet_not_found"},
		{direct + "&sheet=-1", 400, "invalid_request"}, {direct + "&sheet=1&sheet=0", 400, "invalid_request"},
		{"/v1/convert?name=x.csv&target=xlsx&sheet=0", 400, "invalid_request"},
	} {
		resp, b = c.do("POST", tc.url, token, bytes.NewReader(data), nil)
		var p struct{ Code string }
		if resp.StatusCode != tc.status || json.Unmarshal(b, &p) != nil || p.Code != tc.code {
			t.Fatal(tc, resp.StatusCode, string(b))
		}
	}
	missing := upload(httpWorkbook(t, "hidden", "<row><c><f>1+2</f></c></row>"))
	c.json("POST", missing+"/conversions", token, map[string]any{"target_format": "csv"}, 202, &queued)
	if failed := c.waitConversionWithin(token, queued.ID, time.Minute); failed.Code != "formula_without_cache" || failed.Output != "" || failed.Sheet == nil || *failed.Sheet != 1 {
		t.Fatal(failed)
	}
	c.json("PATCH", "/v1/admin/users/"+user.ID, admin, map[string]int{"max_documents": 3}, 200, nil)
	c.json("POST", route, token, map[string]any{"target_format": "csv", "sheet": 1}, 202, &queued)
	if failed := c.waitConversionWithin(token, queued.ID, time.Minute); failed.Code != "quota_exceeded" || failed.Output != "" {
		t.Fatal(failed)
	}
	var list struct{ Items []struct{ ID string } }
	c.json("GET", "/v1/documents", token, nil, 200, &list)
	if len(list.Items) != 3 {
		t.Fatal(list)
	}
}
