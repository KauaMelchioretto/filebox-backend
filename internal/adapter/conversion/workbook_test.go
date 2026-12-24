package conversion

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/KauaMelchioretto/filebox-backend/internal/app"
	"github.com/KauaMelchioretto/filebox-backend/internal/domain"
)

func workbookPartsForTest(rows string) map[string]string {
	const strict = "http://purl.oclc.org/ooxml/officeDocument/relationships"
	return map[string]string{
		"_rels/.rels":             relsXML("book officeDocument /pkg/book.xml"),
		"pkg/book.xml":            `<workbook xmlns="http://purl.oclc.org/ooxml/spreadsheetml/main" xmlns:r="` + strict + `"><workbookPr date1904="0"/><sheets><sheet name="Dados" r:id="tab"/></sheets></workbook>`,
		"pkg/_rels/book.xml.rels": relsXML("tab worksheet ../data/a.xml", "style styles style.xml", "text sharedStrings /data/s.xml"),
		"data/a.xml":              `<worksheet><sheetData>` + rows + `</sheetData></worksheet>`,
		"pkg/style.xml": `<styleSheet><numFmts>
 <numFmt numFmtId="164" formatCode="[Blue]yyyy-mm-dd hh:mm:ss"/>
 <numFmt numFmtId="165" formatCode="[Red]0.00 &quot;days&quot;\m"/>
 <numFmt numFmtId="166" formatCode="[h]:mm:ss"/>
 </numFmts><cellXfs><xf/><xf numFmtId="14"/><xf numFmtId="20"/><xf numFmtId="164"/><xf numFmtId="165"/><xf numFmtId="166"/></cellXfs></styleSheet>`,
		"data/s.xml": `<sst><si><r><t xml:space="preserve"> café </t></r><rPh><t>skip</t></rPh><r><t>_xD83D__xDE00_</t></r></si></sst>`,
	}
}

func xlsxArchive(t *testing.T, parts map[string]string, padding int) []byte {
	t.Helper()
	var buf bytes.Buffer
	z := zip.NewWriter(&buf)
	for name, content := range parts {
		w, err := z.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = io.WriteString(w, content); err != nil {
			t.Fatal(err)
		}
	}
	if padding >= 0 {
		w, err := z.CreateHeader(&zip.FileHeader{Name: "padding", Method: zip.Store})
		if err != nil {
			t.Fatal(err)
		}
		if _, err = w.Write(make([]byte, padding)); err != nil {
			t.Fatal(err)
		}
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func checkCSV(t *testing.T, parts map[string]string, want string, warnings ...string) {
	t.Helper()
	data := xlsxArchive(t, parts, -1)
	var out bytes.Buffer
	got, err := (Engine{}).Convert(t.Context(), "xlsx", data, new(0), &out)
	if err != nil || !slices.Equal(got, append([]string{formattingLost}, warnings...)) || out.String() != want {
		t.Fatalf("csv=%q warnings=%v err=%v", out.String(), got, err)
	}
	records, err := csv.NewReader(&out).ReadAll()
	if err != nil || len(records) != strings.Count(want, "\r\n") {
		t.Fatal(records, err)
	}
}

func TestCSV01Rectangular(t *testing.T) {
	p := workbookPartsForTest(`<row hidden="1"><c t="s"><v>0</v></c><c r="C1" t="inlineStr"><is><r><t>a,"b"</t></r><r><t>&#10;c_x000D_d</t></r></is></c></row>
 <row r="3"><c r="B3" t="str"><v>001</v></c><c t="b"><v>1</v></c><c t="b"><v>0</v></c><c t="e"><v>#N/A</v></c></row>`)
	checkCSV(t, p, " café 😀,,\"a,\"\"b\"\"\nc\rd\",,\r\n,,,,\r\n,001,TRUE,FALSE,#N/A\r\n", hiddenIncluded)
	checkCSV(t, workbookPartsForTest(`<row r="2"><c t="str"><v>_x005F_x0041_</v></c></row><row/>`), "\"\"\r\n_x0041_\r\n")
	// Formatting-only cells, even at the sheet's last position, do not widen the output.
	checkCSV(t, workbookPartsForTest(`<row><c><v>1</v></c><c s="1"/></row><row r="1048576"><c r="XFD1048576" s="1"/></row>`), "1\r\n")
	var x bytes.Buffer
	if err := spreadsheet([]byte("001,Olá\n-5,=1+1"), &x); err != nil {
		t.Fatal(err)
	}
	// The way back guesses the separator, so text with ';' must be quoted.
	var csv, again bytes.Buffer
	parts := workbookPartsForTest(`<row><c t="str"><v>a;b</v></c><c t="str"><v>c</v></c></row>`)
	if _, err := (Engine{}).Convert(t.Context(), "xlsx", xlsxArchive(t, parts, -1), new(0), &csv); err != nil {
		t.Fatal(err)
	}
	if err := spreadsheet(csv.Bytes(), &again); err != nil {
		t.Fatal(err)
	}
	var back bytes.Buffer
	if _, err := (Engine{}).Convert(t.Context(), "xlsx", again.Bytes(), new(0), &back); err != nil || back.String() != "\"a;b\",c\r\n" {
		t.Fatal(back.String(), err)
	}
	var result bytes.Buffer
	if _, err := (Engine{}).Convert(t.Context(), "xlsx", x.Bytes(), new(0), &result); err != nil || result.String() != "001,Olá\r\n-5,'=1+1\r\n" {
		t.Fatal(result.String(), err)
	}
}

func TestCSV02Dates(t *testing.T) {
	p := workbookPartsForTest(`<row><c s="1"><v>59</v></c><c s="1"><v>60</v></c><c s="1"><v>61</v></c><c s="2"><v>0.5</v></c><c s="3"><v>61.25</v></c><c s="4"><v>1.2300E-3</v></c><c s="5"><v>1.5</v></c><c><v>9007199254740993</v></c></row>`)
	checkCSV(t, p, "1900-02-28,1900-02-29,1900-03-01,12:00:00,1900-03-01T06:00:00,0.00123,36:00:00,9007199254740993\r\n")
	p["pkg/book.xml"] = strings.Replace(p["pkg/book.xml"], `date1904="0"`, `date1904="true"`, 1)
	p["data/a.xml"] = `<worksheet><sheetData><row><c s="1"><v>0</v></c></row></sheetData></worksheet>`
	checkCSV(t, p, "1904-01-01\r\n")
}

// The literals below are the ones Excel itself writes for the values in the comments.
func TestCSV03ExcelNumbers(t *testing.T) {
	for raw, want := range map[string]string{
		"19.989999999999998": "19.99", "33.299999999999997": "33.3", "7.0000000000000007E-2": "0.07",
		"4.3499999999999996": "4.35", "-1.1000000000000001": "-1.1", "1.2100000000000002": "1.21",
		"9007199254740993": "9007199254740993", "123456789012345678": "123456789012345678", "0.5": "0.5", "1E+20": "100000000000000000000",
	} {
		if got, err := decimal(raw); err != nil || got != want {
			t.Errorf("%s = %s, %v; want %s", raw, got, err, want)
		}
	}
}

func TestCSV02Formats(t *testing.T) {
	for _, tc := range []struct{ format, value, want string }{
		{"dd/mm/yyyy", "20240115", "20240115"}, // typed without separators: Excel shows #####
		{"dd/mm/yyyy", "2958466", "2958466"},
		{"[h]:mm", "20240115", "20240115"},
		{`[=0]"-";dd/mm/yyyy`, "45292", "2024-01-01"},
		{`[=0]"";[h]:mm`, "1.5", "36:00:00"},
		{`0.00;[Red]-0.00;"d"`, "45292", "45292"},
		{"General;dd/mm/yyyy", "45292", "45292"},
		{"mm:ss.0", "0.000966435185", "00:01:23.5"},
		{"dd/mm/yyyy hh:mm:ss.000", "45292.250000011574", "2024-01-01T06:00:00.001"},
		{"hh:mm:ss", "0.000966435185", "00:01:23"},
		{"mm:ss.0", "0.5", "12:00:00"},
		{`[$-411]ggge"年"m"月"d"日";@`, "45292", "2024-01-01"},
		{"[$-411]ge.m.d;@", "45292", "2024-01-01"},
	} {
		b := &workbook{styles: []numberKind{customFormat(tc.format)}}
		c := &sheetCell{hasValue: true, style: "0"}
		c.raw.WriteString(tc.value)
		if got, err := b.value(c, &sheetLayout{}); err != nil || got != tc.want {
			t.Errorf("%s with %s = %q, %v; want %q", tc.value, tc.format, got, err, tc.want)
		}
	}
}

func TestEscapeFormulas(t *testing.T) {
	for in, want := range map[string]string{
		"a;=3+3;b": "a;'=3+3;b", "a;-5;+7": "a;-5;+7", "a;-x": "a;'-x", "ok\n=4+4": "ok\n'=4+4", "ok\r\n@x": "ok\r\n'@x",
		"itens:\n- a\n-5": "itens:\n'- a\n-5", "a;\"=3+3;b": "a;'\"=3+3;b", "a;+ 3+4;b": "a;'+ 3+4;b", "a; =3": "a;' =3", "a;\"b\"": "a;\"b\"", "ok\n-cmd": "ok\n'-cmd", "- a": "'- a", "\t=1": "'\t'=1", "": "", "a=b;c": "a=b;c",
	} {
		if got := escapeFormulas(in); got != want {
			t.Errorf("%q = %q, want %q", in, got, want)
		}
	}
}

func TestCSV03Formula(t *testing.T) {
	p := workbookPartsForTest(`<row><c><f>1-6</f><v>-5</v></c><c t="str"><f>""</f><v></v></c><c t="str"><v>-5</v></c><c t="str"><v>+0.50</v></c></row>`)
	checkCSV(t, p, "-5,,-5,+0.50\r\n", cachedValues)
	var row strings.Builder
	row.WriteString("<row>")
	for _, prefix := range []string{"=", "+", "-", "@", "＝", "＋", "－", "＠", "&#9;", "&#13;", "&#10;"} {
		fmt.Fprintf(&row, `<c t="inlineStr"><is><t>%sx</t></is></c>`, prefix)
	}
	row.WriteString("</row>")
	p = workbookPartsForTest(row.String())
	p["data/a.xml"] = strings.Replace(p["data/a.xml"], "<sheetData>", `<cols><col hidden="true"/></cols><sheetData>`, 1)
	checkCSV(t, p, "'=x,'+x,'-x,'@x,'＝x,'＋x,'－x,'＠x,'\tx,\"'\rx\",\"'\nx\"\r\n", escapedText, hiddenIncluded)
}

func TestCSV04Invalid(t *testing.T) {
	ole := "\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
	encrypted := ole
	for _, r := range "EncryptedPackage" {
		encrypted += string(r) + "\x00"
	}
	hidden := workbookPartsForTest("")
	hidden["pkg/book.xml"] = strings.Replace(hidden["pkg/book.xml"], "<sheet ", `<sheet state="veryHidden" `, 1)
	for _, tc := range []struct {
		name string
		data []byte
		code string
	}{
		{"zip", []byte("invalid"), ""}, {"ole", []byte(ole), ""}, {"password", []byte(encrypted), "password_protected"},
		{"workbook", xlsxArchive(t, map[string]string{"x": "y"}, -1), ""},
		{"hidden", xlsxArchive(t, hidden, -1), "no_visible_sheet"},
		{"empty", xlsxArchive(t, workbookPartsForTest(`<row><c s="1"/></row>`), -1), "empty_sheet"},
		{"formula", xlsxArchive(t, workbookPartsForTest(`<row><c t="str"><f>NOW()</f></c></row>`), -1), "formula_without_cache"},
		{"corrupt", xlsxArchive(t, workbookPartsForTest("<row>"), -1), ""},
		{"directive", xlsxArchive(t, workbookPartsForTest("<!DOCTYPE data>"), -1), ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := (Engine{}).Convert(t.Context(), "xlsx", tc.data, new(0), io.Discard)
			var failed *app.ConversionFailedError
			if !errors.Is(err, domain.ErrInvalidInput) || tc.code != "" && (!errors.As(err, &failed) || failed.Code != tc.code) {
				t.Fatal(err)
			}
		})
	}
}

func TestCSV05Limits(t *testing.T) {
	for name, rows := range map[string]string{
		"area":   `<row r="123"><c r="XFD123"><v>1</v></c></row>`,
		"row":    `<row r="1048576"><c r="A1048576"><v>1</v></c></row>`,
		"column": `<row><c r="XFE1"/></row>`,
		"text":   `<row><c t="str"><v>` + strings.Repeat("a", maxCellChars+1) + `</v></c></row>`,
		"token":  strings.Repeat(" ", maxXMLToken+4096),
		"depth":  strings.Repeat("<x>", maxXMLDepth),
		"bomb":   strings.Repeat(" ", maxWorksheetXML+1),
		"cells":  strings.Repeat("<row><c/><c/><c/></row>", maxSheetCells/3+1),
	} {
		t.Run(name, func(t *testing.T) {
			data := xlsxArchive(t, workbookPartsForTest(rows), -1)
			if err := workbookCodec(data, "0", io.Discard, io.Discard); !errors.Is(err, domain.ErrPayloadTooLarge) {
				t.Fatal(err)
			}
		})
	}
	parts := workbookPartsForTest("<row><c/></row>")
	for i := range maxZipEntries {
		parts[strconv.Itoa(i)] = ""
	}
	if _, err := openWorkbook(xlsxArchive(t, parts, -1)); !errors.Is(err, domain.ErrPayloadTooLarge) {
		t.Fatal(err)
	}
	parts = workbookPartsForTest("<row><c><v>1</v></c></row>")
	parts["data/s.xml"] = "<sst>" + strings.Repeat("<si/>", maxSharedStrings+1) + "</sst>"
	if err := workbookCodec(xlsxArchive(t, parts, -1), "0", io.Discard, io.Discard); !errors.Is(err, domain.ErrPayloadTooLarge) {
		t.Fatal(err)
	}
}

func TestCSV05InflationBudget(t *testing.T) {
	// Each part fits separately. The second worksheet pass exhausts the total.
	padding := "<!--" + strings.Repeat(" ", 65528) + "-->"
	parts := workbookPartsForTest("<row><c><v>1</v></c></row>" + strings.Repeat(padding, 191))
	parts["data/s.xml"] = "<sst>" + strings.Repeat(padding, 127) + "</sst>"
	parts["pkg/style.xml"] = "<styleSheet>" + strings.Repeat(padding, 8) + "</styleSheet>"
	data := xlsxArchive(t, parts, -1)
	if err := workbookCodec(data, "0", io.Discard, io.Discard); !errors.Is(err, domain.ErrPayloadTooLarge) {
		t.Fatal(err)
	}
	// A forged small size must not turn a truncated stream into a valid sheet.
	data = xlsxArchive(t, workbookPartsForTest("<row><c/></row>"+strings.Repeat(padding, 193)), -1)
	i := bytes.LastIndex(data, []byte("data/a.xml")) - 46
	if i < 0 || string(data[i:i+4]) != "PK\x01\x02" {
		t.Fatal("missing directory record")
	}
	binary.LittleEndian.PutUint32(data[i+24:], 128)
	if err := workbookCodec(data, "0", io.Discard, io.Discard); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatal(err)
	}
}

type countCSV int

func (c *countCSV) Write(p []byte) (int, error) { *c += countCSV(len(p)); return len(p), nil }

// Exercise the actual child at the input, table, row, cell, area and output
// ceilings together. The padding is an unselected, uncompressed part.
func TestCSV06AtLimit(t *testing.T) {
	var rows, shared strings.Builder
	shared.WriteString("<sst>")
	remaining := maxStringBytes
	for i := range maxSharedStrings {
		n := remaining / (maxSharedStrings - i)
		switch i {
		case 0:
			n = 63
		case 1:
			n = 84
		case 2:
			n = 83
		}
		remaining -= n
		shared.WriteString("<si><t>" + strings.Repeat("a", n) + "</t></si>")
	}
	shared.WriteString("</sst>")
	for i := 1; i <= maxRows; i++ {
		index := 1
		if i <= 168*maxRows-maxCSVBytes {
			index = 2
		}
		fmt.Fprintf(&rows, `<row><c t="s"><v>0</v></c><c t="s" r="T%d"><v>%d</v></c></row>`, i, index)
	}
	parts := workbookPartsForTest(rows.String())
	parts["data/s.xml"] = shared.String()
	data := xlsxArchive(t, parts, maxXLSXInput-len(xlsxArchive(t, parts, 0)))
	if len(data) != maxXLSXInput {
		t.Fatal(len(data))
	}
	var size countCSV
	codes, err := (Engine{}).Convert(t.Context(), "xlsx", data, new(0), &size)
	if err != nil || size != maxCSVBytes || !slices.Equal(codes, []string{formattingLost}) {
		t.Fatal(size, codes, err)
	}
	parts = workbookPartsForTest("<row>" + strings.Repeat(`<c t="s"><v>0</v></c>`, 513) + "</row>")
	parts["data/s.xml"] = "<sst><si><t>" + strings.Repeat("a", maxCellChars) + "</t></si></sst>"
	_, err = (Engine{}).Convert(t.Context(), "xlsx", xlsxArchive(t, parts, -1), new(0), io.Discard)
	if !errors.Is(err, domain.ErrPayloadTooLarge) {
		t.Fatal(err)
	}
}
