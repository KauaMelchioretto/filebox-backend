package conversion

import (
	"archive/zip"
	"bufio"
	"bytes"
	"encoding/csv"
	"encoding/xml"
	"io"
	"unicode/utf8"

	"github.com/KauaMelchioretto/filebox-backend/internal/domain"
)

// One worksheet with inline strings avoids a shared string table, temporary
// files and formula evaluation. Cells and rows are emitted in document order.
var workbookParts = []struct{ name, xml string }{
	{"[Content_Types].xml", `<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
 <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
 <Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>
 <Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>
 </Types>`},
	{"_rels/.rels", `<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
 <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>
 </Relationships>`},
	{"xl/workbook.xml", `<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
 <sheets><sheet name="Dados" sheetId="1" r:id="rId1"/></sheets></workbook>`},
	{"xl/_rels/workbook.xml.rels", `<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
 <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>
 </Relationships>`},
}

// Ignore separators inside quoted fields, including multiline headers.
func csvSeparator(data []byte) byte {
	quoted := false
	for _, b := range data {
		switch b {
		case '"':
			quoted = !quoted
		case ',', ';':
			if !quoted {
				return b
			}
		case '\n':
			if !quoted {
				return ','
			}
		}
	}
	return ','
}

func spreadsheet(data []byte, dst io.Writer) error {
	// Bound encoding/csv's per-record field index allocation even on an input
	// consisting solely of separators.
	delim := csvSeparator(data)
	const maxCells = 200_000
	if bytes.Count(data, []byte{delim}) > maxCells {
		return domain.ErrPayloadTooLarge
	}
	r := csv.NewReader(bytes.NewReader(data))
	r.Comma = rune(delim)
	r.ReuseRecord = true
	// Exports reais costumam ter linhas com quantidades diferentes de campos.
	r.FieldsPerRecord = -1

	z := zip.NewWriter(dst)
	for _, part := range workbookParts {
		w, err := z.Create(part.name)
		if err != nil {
			return err
		}
		if _, err = io.WriteString(w, part.xml); err != nil {
			return err
		}
	}
	sheet, err := z.Create("xl/worksheets/sheet1.xml")
	if err != nil {
		return err
	}
	w := bufio.NewWriter(sheet)
	w.WriteString(`<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>`)
	cells := 0
	for {
		record, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return domain.ErrInvalidInput
		}
		cells += len(record)
		if cells > maxCells || len(record) > 16384 {
			return domain.ErrPayloadTooLarge
		}
		w.WriteString("<row>")
		for _, field := range record {
			if utf8.RuneCountInString(field) > 32767 {
				return domain.ErrPayloadTooLarge
			}
			w.WriteString(`<c t="inlineStr"><is><t xml:space="preserve">`)
			if err := xml.EscapeText(w, []byte(field)); err != nil {
				return err
			}
			w.WriteString("</t></is></c>")
		}
		if _, err := w.WriteString("</row>"); err != nil {
			return err
		}
	}
	if cells == 0 {
		return domain.ErrInvalidInput
	}
	w.WriteString("</sheetData></worksheet>")
	if err := w.Flush(); err != nil {
		return err
	}
	return z.Close()
}
