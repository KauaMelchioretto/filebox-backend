package e2e

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"net/url"
	"os/exec"
	"reflect"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// CSV01.
func TestCSV01_SingleSheet(t *testing.T) {
	t.Parallel()
	s := start(t)
	u := s.register("ana")
	original := workbook(t, []string{"Nome", "Cidade", "São João"}, tab{name: "Clientes &amp; Cia",
		rows: `<row r="1"><c r="A1" t="s"><v>0</v></c><c r="B1" t="s"><v>1</v></c></row><row r="2"><c r="A2" t="inlineStr"><is><t>Zoé</t></is></c><c r="B2" t="s"><v>2</v></c></row>`})
	id := u.upload("cadastro.final.xlsx", original)

	found := false
	for _, f := range u.do("GET", "/v1/convert/formats", nil).want(200).json["formats"].([]any) {
		f := f.(obj)
		found = found || f["source"] == "xlsx" && f["target"] == "csv" && f["available"] == true
	}
	if !found {
		t.Error("xlsx to csv is not among the formats")
	}
	if r := u.do("GET", "/v1/documents/"+id+"/conversions", nil).want(200); !reflect.DeepEqual(r.json["targets"], []any{"csv"}) {
		t.Errorf("targets: %s", r.body)
	}
	if r := u.do("GET", "/v1/documents/"+id+"/sheets", nil).want(200); !reflect.DeepEqual(r.json,
		obj{"hidden_sheets": 0.0, "sheets": []any{obj{"index": 0.0, "name": "Clientes & Cia"}}}) {
		t.Errorf("sheets: %s", r.body)
	}

	out, job := u.convert(id, "csv", nil)
	want := "Nome,Cidade\r\nZoé,São João\r\n"
	if got := string(u.content(out)); got != want || !utf8.ValidString(got) {
		t.Errorf("csv %q, want %q", got, want)
	}
	if job.json["sheet"] != 0.0 || job.json["source_document_id"] != id || warnings(job) != "formatting_lost" {
		t.Errorf("job: %s", job.body)
	}
	doc := u.do("GET", "/v1/documents/"+out, nil).want(200)
	mustEqual(t, "name", doc.str("name"), "cadastro.final.csv")
	mustEqual(t, "mime_type", doc.str("mime_type"), "text/csv; charset=utf-8")
	mustEqual(t, "documents", len(u.documents()), 2)
	u.holds(id, original)
	r := s.do("GET", u.ticket(out), "", nil).want(200)
	mustEqual(t, "download by ticket", string(r.body), want)

	// The same without storing anything.
	r = u.do("POST", "/v1/convert?target=csv&name=cadastro.xlsx", original).want(200)
	mustEqual(t, "direct conversion", string(r.body), want)
	mustEqual(t, "X-Conversion-Warnings", r.header.Get("X-Conversion-Warnings"), "formatting_lost")
	if d := r.header.Get("Content-Disposition"); !strings.HasPrefix(d, "attachment;") || !strings.Contains(d, `filename="cadastro.csv"`) {
		t.Errorf("Content-Disposition %q", d)
	}
	mustEqual(t, "documents", len(u.documents()), 2)
	s.restart()
	u.login()
	mustEqual(t, "after a restart", string(u.content(out)), want)
	s.tidy(2)
}

// CSV02.
func TestCSV02_SheetSelection(t *testing.T) {
	t.Parallel()
	s := start(t)
	u := s.register("ana")
	many := u.upload("vendas.xlsx", workbook(t, nil,
		tab{name: "Jan", rows: cells("janeiro", "1")}, tab{name: "Segredo", state: "hidden", rows: cells("oculta")},
		tab{name: "Fev/2026", rows: cells("fevereiro", "2") + cells("total", "3")},
		tab{name: "Interno", state: "veryHidden", rows: cells("muito oculta")}, tab{name: "Vazia"}))

	r := u.do("GET", "/v1/documents/"+many+"/sheets", nil).want(200)
	if !reflect.DeepEqual(r.json, obj{"hidden_sheets": 2.0, "sheets": []any{
		obj{"index": 0.0, "name": "Jan"}, obj{"index": 2.0, "name": "Fev/2026"}, obj{"index": 4.0, "name": "Vazia"}}}) {
		t.Errorf("sheets: %s", r.body)
	}
	if strings.Contains(string(r.body), "Segredo") || strings.Contains(string(r.body), "Interno") {
		t.Error("the names of hidden worksheets are shown")
	}
	out, _ := u.convert(many, "csv", 2)
	mustEqual(t, "second visible sheet", string(u.content(out)), "fevereiro,2\r\ntotal,3\r\n")
	mustEqual(t, "name", u.do("GET", "/v1/documents/"+out, nil).want(200).str("name"), "vendas - Fev_2026.csv")
	out, _ = u.convert(many, "csv", 0)
	mustEqual(t, "first sheet", string(u.content(out)), "janeiro,1\r\n")

	u.tryConvert(many, "csv", nil).problem(422, "sheet_required")
	for _, bad := range []any{-1, "0", 1.5, "Jan"} {
		u.tryConvert(many, "csv", bad).problem(400, "invalid_request")
	}
	u.convertFails(many, "csv", 1, "sheet_hidden")
	u.convertFails(many, "csv", 3, "sheet_hidden")
	u.convertFails(many, "csv", 5, "sheet_not_found")
	u.convertFails(many, "csv", 4, "empty_sheet")

	hidden := workbook(t, nil, tab{name: "A", state: "hidden", rows: cells("a")}, tab{name: "B", state: "veryHidden", rows: cells("b")})
	none := u.upload("ocultas.xlsx", hidden)
	u.do("GET", "/v1/documents/"+none+"/sheets", nil).problem(422, "no_visible_sheet")
	u.convertFails(none, "csv", nil, "no_visible_sheet")
	u.convertFails(none, "csv", 0, "no_visible_sheet")
	// One visible sheet among hidden ones is chosen, whatever its position.
	one := u.upload("uma.xlsx", workbook(t, nil, tab{name: "A", state: "hidden", rows: cells("a")}, tab{name: "B", rows: cells("b")}))
	out, job := u.convert(one, "csv", nil)
	mustEqual(t, "only visible sheet", string(u.content(out)), "b\r\n")
	mustEqual[any](t, "sheet", job.json["sheet"], 1.0)

	// The direct conversion follows the same rules.
	direct := func(query string, data []byte) response {
		t.Helper()
		return u.do("POST", "/v1/convert?target=csv&name=x.xlsx"+query, data)
	}
	direct("", hidden).problem(422, "no_visible_sheet")
	mustEqual(t, "file sheets", u.do("POST", "/v1/convert/sheets?name=x.xlsx", hidden).problem(422, "no_visible_sheet").status, 422)
	data := u.content(many)
	direct("", data).problem(422, "sheet_required")
	direct("&sheet=1", data).problem(422, "sheet_hidden")
	direct("&sheet=9", data).problem(422, "sheet_not_found")
	direct("&sheet=4", data).problem(422, "empty_sheet")
	direct("&sheet=-1", data).problem(400, "invalid_request")
	mustEqual(t, "direct second sheet", string(direct("&sheet=2", data).want(200).body), "fevereiro,2\r\ntotal,3\r\n")
	// Only an XLSX has sheets.
	text := u.upload("notas.csv", []byte("a,b"))
	u.tryConvert(text, "xlsx", 0).problem(400, "invalid_request")
	u.do("GET", "/v1/documents/"+text+"/sheets", nil).problem(422, "unsupported_conversion")
}

// CSV03. The dates around the fictitious 1900-02-29 and the 1904 epoch are in conversion
// TestCSV02Dates.
func TestCSV03_Values(t *testing.T) {
	t.Parallel()
	s := start(t)
	u := s.register("ana")
	texts := []string{"ação", "😀 família 👨‍👩‍👧", "a,b", `diz "oi"`, "linha 1&#10;linha 2", "007", " espaço ", "日本語", "&lt;b&gt; &amp; c"}
	var row strings.Builder
	row.WriteString(`<row r="2">`) // the first row is empty
	for i := range texts {
		fmt.Fprintf(&row, `<c r="%c2" t="s"><v>%d</v></c>`, 'B'+i, i)
	}
	row.WriteString("</row>")
	id := u.upload("valores.xlsx", workbook(t, texts, tab{name: "Plan1", rows: row.String() +
		`<row r="4"><c r="A4"><v>-1234.5</v></c><c r="B4" t="b"><v>1</v></c><c r="C4" t="b"><v>0</v></c>` +
		`<c r="D4" s="1"><v>46380</v></c><c r="E4" s="2"><v>46380.75</v></c><c r="F4" s="3"><v>0.5</v></c><c r="G4" s="4"><v>1.5</v></c>` +
		`<c r="H4" s="5"><v>-1500.4</v></c><c r="I4" s="6"><v>0.25</v></c><c r="J4"><v>1.2E+20</v></c></row>` +
		`<row r="5"><c r="J5" t="e"><v>#DIV/0!</v></c></row><row r="6"><c r="A6" s="1"/></row>`}))
	out, _ := u.convert(id, "csv", nil)
	got := u.content(out)
	want := [][]string{
		{"", "", "", "", "", "", "", "", "", ""},
		{"", "ação", "😀 família 👨‍👩‍👧", "a,b", `diz "oi"`, "linha 1\nlinha 2", "007", " espaço ", "日本語", "<b> & c"},
		{"", "", "", "", "", "", "", "", "", ""},
		{"-1234.5", "TRUE", "FALSE", "2026-12-24", "2026-12-24T18:00:00", "12:00:00", "36:00:00", "-1500.4", "0.25", "120000000000000000000"},
		{"", "", "", "", "", "", "", "", "", "#DIV/0!"},
	}
	if records := readCSV(t, got); !reflect.DeepEqual(records, want) {
		t.Errorf("records\n%q\nwant\n%q", records, want)
	}
	if bytes.HasPrefix(got, []byte("\xef\xbb\xbf")) || !utf8.Valid(got) || !bytes.HasSuffix(got, []byte("\r\n")) ||
		bytes.Count(got, []byte("\r\n")) != len(want) || bytes.Count(got, []byte("\n")) != len(want)+1 {
		t.Errorf("not UTF-8 without BOM, or line endings changed: %q", got)
	}

	// Back to XLSX and to CSV again, through the existing converter.
	again, _ := u.convert(out, "xlsx", nil)
	last, _ := u.convert(again, "csv", nil)
	if records := readCSV(t, u.content(last)); !reflect.DeepEqual(records[1], want[1]) {
		t.Errorf("after a round trip\n%q\nwant\n%q", records[1], want[1])
	}
}

// CSV04.
func TestCSV04_Formulas(t *testing.T) {
	t.Parallel()
	s := start(t)
	u := s.register("ana")
	cached := u.upload("cache.xlsx", workbook(t, nil, tab{name: "P", rows: `<row><c><f>1+1</f><v>2</v></c><c t="str"><f>"a"&amp;"b"</f><v>ab</v></c>` +
		`<c t="b"><f>TRUE()</f><v>1</v></c><c><f>-5</f><v>-5</v></c><c t="str"><f>CHAR(61)</f><v>=1+1</v></c><c t="str"><f>""</f><v></v></c></row>`}))
	out, job := u.convert(cached, "csv", nil)
	mustEqual(t, "cached values", string(u.content(out)), "2,ab,TRUE,-5,'=1+1,\r\n")
	mustEqual(t, "warnings", warnings(job), "formatting_lost,formula_cached_values,formula_text_escaped")

	missing := u.upload("sem-cache.xlsx", workbook(t, nil, tab{name: "P", rows: cells("cabeçalho") + `<row><c><f>SUM(A1:A9)</f></c></row>`}))
	before := len(u.documents())
	u.convertFails(missing, "csv", nil, "formula_without_cache")
	mustEqual(t, "documents after a refused formula", len(u.documents()), before)
	u.do("POST", "/v1/convert?target=csv&name=x.xlsx", u.content(missing)).problem(422, "formula_without_cache")

	// Text that a spreadsheet would run is escaped; numbers, even stored as text, are not.
	texts := []string{"=HYPERLINK(\"http://x\")", "+cmd|' /C calc'!A0", "-2+3", "@SUM(1)", "＝1", "＋1", "－1a", "＠x", "&#9;=1", "_x000D_=1",
		"-5", "+55", "-0.5", "a=b", "'já", " =1", "a;=3+3;b", "itens:\n- a\n=4+4"}
	want := []string{"'=HYPERLINK(\"http://x\")", "'+cmd|' /C calc'!A0", "'-2+3", "'@SUM(1)", "'＝1", "'＋1", "'－1a", "'＠x", "'\t'=1", "'\r'=1",
		"-5", "+55", "-0.5", "a=b", "'já", " =1", "a;'=3+3;b", "itens:\n'- a\n'=4+4"}
	escaped := u.upload("texto.xlsx", workbook(t, nil, tab{name: "P", rows: cells(texts...) + `<row><c><v>-7</v></c></row>`}))
	out, job = u.convert(escaped, "csv", nil)
	records := readCSV(t, u.content(out))
	if !reflect.DeepEqual(records[0], want) || records[1][0] != "-7" {
		t.Errorf("escaped\n%q\nwant\n%q", records, want)
	}
	mustEqual(t, "warnings", warnings(job), "formatting_lost,formula_text_escaped")
}

// limitWorkbook is a valid workbook at the limits of rows, cells, area and shared strings.
func limitWorkbook(t *testing.T) []byte {
	t.Helper()
	const rows = 100_000
	var b strings.Builder
	shared := make([]string, rows)
	for i := range rows {
		shared[i] = fmt.Sprintf("texto número %06d com enchimento", i)
		fmt.Fprintf(&b, `<row r="%d"><c r="A%d" t="s"><v>%d</v></c><c r="T%d"><v>%d.5</v></c></row>`, i+1, i+1, i, i+1, i)
	}
	return workbook(t, shared, tab{name: "Limite", rows: b.String()})
}

// CSV05. Not provable here: the memory on the TV Box itself. Unit: conversion TestCSV05Limits,
// TestCSV05InflationBudget and TestCSV06AtLimit, app TestFailedConversionNeverPublishes.
func TestCSV05_InvalidInputLimitsAndMemory(t *testing.T) {
	t.Parallel()
	s := start(t, "FILEBOX_DEFAULT_MAX_DOCUMENTS=100")
	u := s.register("ana")
	good := workbook(t, nil, tab{name: "P", rows: cells("a")})

	encrypted := []byte("\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + strings.Repeat("\x00", 1000))
	for _, r := range "EncryptedPackage" {
		encrypted = append(encrypted, byte(r), 0)
	}
	many := workbookParts(nil, tab{name: "P", rows: cells("a")})
	for i := range 1100 {
		many[fmt.Sprintf("xl/extra%d.xml", i)] = ""
	}
	forged := bytes.Clone(good)
	i := bytes.LastIndex(forged, []byte("xl/worksheets/sheet1.xml")) - 46
	binary.LittleEndian.PutUint32(forged[i+24:], 1<<31)
	external := workbookParts(nil, tab{name: "P", rows: cells("a")})
	external["xl/workbook.xml"] = `<!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]>` + external["xl/workbook.xml"]
	stored := 0
	for _, tc := range []struct {
		name string
		data []byte
		code string
	}{
		{"truncado", good[:len(good)/2], "invalid_file"},
		{"texto", []byte("isto não é uma planilha"), "invalid_file"},
		{"vazio", nil, "invalid_file"},
		{"zip-comum", zipParts(t, map[string]string{"a.txt": "a"}), "invalid_file"},
		{"legado", encrypted[:512], "invalid_file"},
		{"senha", encrypted, "password_protected"},
		{"entidades", zipParts(t, external), "invalid_file"},
		{"entradas", zipParts(t, many), "limit_exceeded"},
		{"tamanho-forjado", forged, "limit_exceeded"},
		{"descompactacao", workbook(t, nil, tab{name: "P", rows: strings.Repeat("<!--"+strings.Repeat("x", 60000)+"-->", 220) + cells("a")}), "limit_exceeded"},
		{"linhas", workbook(t, nil, tab{name: "P", rows: `<row r="100001"><c t="b"><v>1</v></c></row>`}), "limit_exceeded"},
		{"colunas", workbook(t, nil, tab{name: "P", rows: `<row r="1"><c r="XFE1"><v>1</v></c></row>`}), "limit_exceeded"},
		{"area", workbook(t, nil, tab{name: "P", rows: `<row r="1"><c r="XFD1"><v>1</v></c></row><row r="200"><c r="A200"><v>1</v></c></row>`}), "limit_exceeded"},
		{"celula", workbook(t, nil, tab{name: "P", rows: cells(strings.Repeat("x", 32768))}), "limit_exceeded"},
		{"entrada", bytes.Repeat([]byte("PK"), 2<<20+1), "payload_too_large"},
	} {
		if tc.data == nil {
			tc.data = []byte{}
		}
		id := u.upload(tc.name+".xlsx", tc.data)
		stored++
		t.Logf("%s", tc.name)
		u.convertFails(id, "csv", nil, tc.code)
		r := u.do("POST", "/v1/convert?target=csv&name=x.xlsx", tc.data)
		if status := map[string]int{"limit_exceeded": 413, "payload_too_large": 413}[tc.code]; r.json["code"] != tc.code || r.status != max(status, 422) && r.status != status {
			t.Errorf("%s, direct: %d %s, want %s", tc.name, r.status, r.body, tc.code)
		}
	}
	mustEqual(t, "documents after the failures", len(u.documents()), stored)
	s.tidy(stored)

	// Quota: refused by the job without leaving anything behind, and possible once there is room.
	b := s.register("bia")
	admin := s.admin()
	source := b.upload("cota.xlsx", good)
	admin.do("PATCH", "/v1/admin/users/"+b.id, obj{"max_documents": 1}).want(200)
	b.convertFails(source, "csv", nil, "quota_exceeded")
	mustEqual(t, "documents over the quota", len(b.documents()), 1)
	b.do("POST", "/v1/convert?target=csv&name=x.xlsx", good).want(200) // stores nothing
	s.tidy(stored + 1)
	admin.do("PATCH", "/v1/admin/users/"+b.id, obj{"max_documents": 2}).want(200)
	b.convert(source, "csv", nil)
	s.tidy(stored + 2)

	// A valid workbook at the limit, and what it takes.
	limit := limitWorkbook(t)
	id := u.upload("limite.xlsx", limit)
	begin := time.Now()
	out, _ := u.convert(id, "csv", nil)
	records := readCSV(t, u.content(out))
	if len(records) != 100_000 || records[99_999][0] != "texto número 099999 com enchimento" || records[99_999][19] != "99999.5" {
		t.Errorf("%d records, last %q", len(records), records[len(records)-1])
	}
	server := peakMemory(s.cmd.Process.Pid)
	codec := codecPeak(t, limit)
	t.Logf("workbook of %d bytes at the limit: %v, server peak %.1f MiB, converter peak %.1f MiB",
		len(limit), time.Since(begin).Round(time.Millisecond), float64(server)/(1<<20), float64(codec)/(1<<20))
	if codec > 96<<20 {
		t.Errorf("the converter took %d MiB", codec>>20)
	}
	s.tidy(stored + 4)
}

// codecPeak runs the converter process as the server does and returns its peak memory.
func codecPeak(t *testing.T, data []byte) uint64 {
	t.Helper()
	cmd := exec.Command(serverBinary, "convert", "xlsx:0")
	cmd.Env = []string{"GOMAXPROCS=1", "GOMEMLIMIT=64MiB"}
	cmd.Stdin = bytes.NewReader(data)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	var peak uint64
	for {
		peak = max(peak, peakMemory(cmd.Process.Pid))
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("converter: %v", err)
			}
			return peak
		case <-time.After(2 * time.Millisecond):
		}
	}
}

func picture(t *testing.T, format string) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, 32, 16))
	for i := range 32 {
		img.Set(i, i/2, color.RGBA{200, uint8(i * 8), 10, 255})
	}
	var buf bytes.Buffer
	var err error
	if format == "png" {
		err = png.Encode(&buf, img)
	} else {
		err = jpeg.Encode(&buf, img, nil)
	}
	if err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// CSV06. Deactivating and deleting the account during a conversion are in ADM02 and ADM04. Unit:
// sqlite TestConversionCommitAndRedelivery and TestInactiveOwnerCannotPublish, app
// TestSheetRecheckedAndInactivePublication and TestConversionQueueAndCrashRecovery.
func TestCSV06_IsolationInterruptionAndRegression(t *testing.T) {
	t.Parallel()
	s := start(t)
	u, other := s.register("ana"), s.register("bia")
	source := u.upload("dados.xlsx", workbook(t, nil, tab{name: "P", rows: cells("um", "dois")}))

	first, job := u.convert(source, "csv", nil)
	jobID := job.str("id")
	other.do("GET", "/v1/documents/"+source+"/sheets", nil).problem(404, "not_found")
	other.do("GET", "/v1/documents/"+source+"/conversions", nil).problem(404, "not_found")
	other.tryConvert(source, "csv", nil).problem(404, "not_found")
	other.do("GET", "/v1/conversions/"+jobID, nil).problem(404, "not_found")
	other.do("GET", "/v1/documents/"+first+"/content", nil).problem(404, "not_found")
	mustEqual(t, "documents of the other user", len(other.documents()), 0)

	// Repeating it gives another document that shares the stored content.
	second, _ := u.convert(source, "csv", nil)
	if first == second {
		t.Error("a repeated conversion returned the same document")
	}
	s.tidy(2)
	u.do("DELETE", "/v1/documents/"+first, nil).want(204)
	mustEqual(t, "copy after deleting its twin", string(u.content(second)), "um,dois\r\n")
	u.do("GET", "/v1/conversions/"+jobID, nil).want(200)

	// Interrupted conversions: slowJobs keeps the single worker busy for a while, so the
	// jobs behind it are still waiting when the source, the session or the server goes away.
	queue := func(u *user) (busy []string, small string) {
		t.Helper()
		return u.slowJobs(4), u.upload("pequeno.csv", []byte("a,b\n"))
	}
	_, small := queue(u)
	waiting := u.tryConvert(small, "xlsx", nil).want(202)
	if st := waiting.str("status"); st != "queued" {
		t.Errorf("new job is %s", st)
	}
	u.do("DELETE", "/v1/documents/"+small, nil).want(204)
	if r := u.finish(waiting.str("id")); r.json["error_code"] != "source_not_found" {
		t.Errorf("source deleted meanwhile: %s", r.body)
	}

	jobs, small := queue(other)
	jobs = append(jobs, other.tryConvert(small, "xlsx", nil).want(202).str("id"))
	eventually(t, 10*time.Second, "a running conversion", func() bool {
		return other.do("GET", "/v1/conversions/"+jobs[0], nil).want(200).json["status"] != "queued"
	})
	other.do("POST", "/v1/auth/logout", nil).want(204)
	left := time.Now()
	other.login()
	failed := 0
	for _, id := range jobs {
		r := other.finish(id)
		if r.json["status"] == "failed" {
			failed++
			mustEqual[any](t, "error after signing out", r.json["error_code"], "authorization_expired")
		} else if at, err := time.Parse(time.RFC3339, r.str("finished_at")); err != nil || at.After(left) {
			t.Errorf("published at %v, after signing out at %v (%v)", at, left, err)
		}
	}
	if failed == 0 {
		t.Error("every job ended before signing out: nothing was tested")
	}
	mustEqual(t, "documents after signing out", len(other.documents()), 2+len(jobs)-failed)

	jobs, _ = queue(u)
	s.restart()
	u.login()
	other.login()
	failed = 0
	for _, id := range jobs {
		if r := u.do("GET", "/v1/conversions/"+id, nil).want(200); r.json["status"] == "failed" {
			failed++
			mustEqual[any](t, "error after a restart", r.json["error_code"], "authorization_expired")
		} else {
			mustEqual[any](t, "status after a restart", r.json["status"], "succeeded")
		}
	}
	if failed == 0 {
		t.Error("every job ended before the restart: nothing was tested")
	}
	s.tidy(s.count(`SELECT count(DISTINCT blob_id) FROM documents`))

	// The converters that already existed.
	for _, tc := range []struct{ name, target, content, want string }{
		{"a.csv", "xlsx", "a,b\n1,2\n", "PK\x03\x04"},
		{"a.txt", "md", "título #1", `título \#1`},
		{"a.md", "html", "# Olá", "<h1>Olá</h1>"},
		{"a.html", "md", "<h1>Olá</h1>", "# Olá"},
		{"a.png", "jpeg", string(picture(t, "png")), "\xff\xd8\xff"},
		{"a.jpg", "png", string(picture(t, "jpeg")), "\x89PNG"},
	} {
		out, job := u.convert(u.upload(tc.name, []byte(tc.content)), tc.target, nil)
		if got := u.content(out); !bytes.Contains(got, []byte(tc.want)) {
			t.Errorf("%s to %s: %.80q", tc.name, tc.target, got)
		}
		if job.json["sheet"] != nil || job.json["warnings"] != nil {
			t.Errorf("%s to %s: %s", tc.name, tc.target, job.body)
		}
		u.do("POST", "/v1/convert?target="+tc.target+"&name="+url.QueryEscape(tc.name), []byte(tc.content)).want(200)
	}
	word := u.upload("a.docx", []byte("x"))
	u.tryConvert(word, "pdf", nil).problem(422, "converter_not_configured")
	u.tryConvert(word, "csv", nil).problem(422, "unsupported_conversion")
}
