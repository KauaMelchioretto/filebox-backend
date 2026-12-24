package e2e

import (
	"archive/zip"
	"bytes"
	"encoding/csv"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"
)

// tab is a worksheet of a synthetic workbook. rows is the XML inside sheetData.
type tab struct{ name, state, rows string }

const (
	mainNS = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
	relNS  = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
	pkgNS  = "http://schemas.openxmlformats.org/package/2006/relationships"
)

// workbookParts lays a workbook out as Excel does. Styles 1 to 6 are a date, a date and time, a
// time, a duration, a currency and a percentage; shared are the shared strings.
func workbookParts(shared []string, tabs ...tab) map[string]string {
	const decl = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` + "\r\n"
	var sheets, rels, sst strings.Builder
	parts := map[string]string{}
	for i, tb := range tabs {
		state := ""
		if tb.state != "" {
			state = ` state="` + tb.state + `"`
		}
		fmt.Fprintf(&sheets, `<sheet name="%s" sheetId="%d"%s r:id="rId%d"/>`, tb.name, i+10, state, i+1)
		fmt.Fprintf(&rels, `<Relationship Id="rId%d" Type="%s/worksheet" Target="worksheets/sheet%d.xml"/>`, i+1, relNS, i+1)
		parts[fmt.Sprintf("xl/worksheets/sheet%d.xml", i+1)] = decl + `<worksheet xmlns="` + mainNS + `"><sheetData>` + tb.rows + `</sheetData></worksheet>`
	}
	for _, s := range shared {
		sst.WriteString(`<si><t xml:space="preserve">` + s + `</t></si>`)
	}
	parts["[Content_Types].xml"] = decl + `<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="xml" ContentType="application/xml"/></Types>`
	parts["_rels/.rels"] = decl + `<Relationships xmlns="` + pkgNS + `"><Relationship Id="rId1" Type="` + relNS + `/officeDocument" Target="xl/workbook.xml"/></Relationships>`
	parts["xl/workbook.xml"] = decl + `<workbook xmlns="` + mainNS + `" xmlns:r="` + relNS + `"><workbookPr/><sheets>` + sheets.String() + `</sheets></workbook>`
	parts["xl/_rels/workbook.xml.rels"] = decl + `<Relationships xmlns="` + pkgNS + `">` + rels.String() +
		`<Relationship Id="rIdS" Type="` + relNS + `/styles" Target="styles.xml"/><Relationship Id="rIdT" Type="` + relNS + `/sharedStrings" Target="sharedStrings.xml"/></Relationships>`
	parts["xl/sharedStrings.xml"] = decl + `<sst xmlns="` + mainNS + `">` + sst.String() + `</sst>`
	parts["xl/styles.xml"] = decl + `<styleSheet xmlns="` + mainNS + `"><numFmts count="3"><numFmt numFmtId="164" formatCode="dd/mm/yyyy\ hh:mm:ss"/><numFmt numFmtId="165" formatCode="[h]:mm:ss"/><numFmt numFmtId="166" formatCode="&quot;R$&quot;\ #,##0.00"/></numFmts>` +
		`<cellXfs count="7"><xf numFmtId="0"/><xf numFmtId="14"/><xf numFmtId="164"/><xf numFmtId="20"/><xf numFmtId="165"/><xf numFmtId="166"/><xf numFmtId="9"/></cellXfs></styleSheet>`
	return parts
}

func zipParts(t *testing.T, parts map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	z := zip.NewWriter(&buf)
	for _, name := range slices.Sorted(maps.Keys(parts)) {
		w, err := z.Create(name)
		if err == nil {
			_, err = w.Write([]byte(parts[name]))
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func workbook(t *testing.T, shared []string, tabs ...tab) []byte {
	t.Helper()
	return zipParts(t, workbookParts(shared, tabs...))
}

// cells is one row of inline strings.
func cells(values ...string) string {
	var b strings.Builder
	b.WriteString("<row>")
	for _, v := range values {
		b.WriteString(`<c t="inlineStr"><is><t xml:space="preserve">` + v + `</t></is></c>`)
	}
	b.WriteString("</row>")
	return b.String()
}

func (u *user) tryConvert(id, target string, sheet any) response {
	u.s.t.Helper()
	body := obj{"target_format": target}
	if sheet != nil {
		body["sheet"] = sheet
	}
	return u.do("POST", "/v1/documents/"+id+"/conversions", body)
}

// finish polls a conversion until it ends.
func (u *user) finish(job string) response {
	u.s.t.Helper()
	var r response
	eventually(u.s.t, 60*time.Second, "the end of conversion "+job, func() bool {
		r = u.do("GET", "/v1/conversions/"+job, nil).want(200)
		return r.json["status"] == "succeeded" || r.json["status"] == "failed"
	})
	return r
}

// convert converts a stored document and returns the id of the copy and the ended job.
func (u *user) convert(id, target string, sheet any) (string, response) {
	u.s.t.Helper()
	r := u.finish(u.tryConvert(id, target, sheet).want(202).str("id"))
	if r.json["status"] != "succeeded" {
		u.s.t.Fatalf("conversion to %s: %s", target, r.body)
	}
	return r.str("output_document_id"), r
}

// convertFails requires a conversion to be refused with code, at once or by the job.
func (u *user) convertFails(id, target string, sheet any, code string) {
	u.s.t.Helper()
	r := u.tryConvert(id, target, sheet)
	if r.status != 202 {
		if r.json["code"] != code || r.status < 400 || r.status > 499 {
			u.s.t.Errorf("conversion: %d %s, want %s", r.status, r.body, code)
		}
		return
	}
	if r = u.finish(r.str("id")); r.json["status"] != "failed" || r.json["error_code"] != code || r.json["output_document_id"] != nil {
		u.s.t.Errorf("conversion: %s, want a failure with %s", r.body, code)
	}
}

func (u *user) content(id string) []byte {
	u.s.t.Helper()
	return u.do("GET", "/v1/documents/"+id+"/content", nil).want(200).body
}

func warnings(r response) string {
	list, _ := r.json["warnings"].([]any)
	var out []string
	for _, w := range list {
		out = append(out, fmt.Sprint(w))
	}
	return strings.Join(out, ",")
}

// readCSV reads the output with an independent reader, which also requires every record to have
// the same number of fields.
func readCSV(t *testing.T, data []byte) [][]string {
	t.Helper()
	records, err := csv.NewReader(bytes.NewReader(data)).ReadAll()
	if err != nil {
		t.Fatalf("invalid CSV: %v: %.300q", err, data)
	}
	return records
}
