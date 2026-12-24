package conversion

import (
	"bufio"
	"encoding/xml"
	"io"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/KauaMelchioretto/filebox-backend/internal/domain"
)

const (
	formattingLost = "formatting_lost"
	cachedValues   = "formula_cached_values"
	escapedText    = "formula_text_escaped"
	hiddenIncluded = "hidden_rows_or_columns_included"
)

// sheetLayout covers the cells that hold something. Spreadsheet programs also write
// formatting-only rows and cells, sometimes at the very end of the sheet.
type sheetLayout struct {
	width, height, cells    int
	hidden, cached, escaped bool
}

func (l *sheetLayout) warnings() []string {
	out := []string{formattingLost}
	if l.cached {
		out = append(out, cachedValues)
	}
	if l.escaped {
		out = append(out, escapedText)
	}
	if l.hidden {
		out = append(out, hiddenIncluded)
	}
	return out
}

func (b *workbook) export(part string, dst io.Writer) ([]string, error) {
	var layout sheetLayout
	if err := b.scanSheet(part, &layout, nil); err != nil {
		return nil, err
	}
	if layout.height == 0 {
		return nil, sheetError("empty_sheet")
	}
	if err := b.readStyles(); err != nil {
		return nil, err
	}
	if err := b.readStrings(); err != nil {
		return nil, err
	}
	out := &csvOutput{w: bufio.NewWriter(dst), width: layout.width, row: 1}
	var pass sheetLayout
	if err := b.scanSheet(part, &pass, out); err != nil {
		return nil, err
	}
	if err := out.finishRows(layout.height); err != nil {
		return nil, err
	}
	if err := out.w.Flush(); err != nil {
		return nil, err
	}
	return pass.warnings(), nil
}

func (b *workbook) readStrings() error {
	if b.stringsPath == "" {
		return nil
	}
	var value strings.Builder
	left := maxStringBytes
	return b.walk(b.stringsPath, "sst", maxStringsXML, func(stack []string, t xml.Token) error {
		if len(stack) < 2 || stack[1] != "si" {
			return nil
		}
		switch v := t.(type) {
		case xml.StartElement:
			if len(stack) == 2 && len(b.shared) >= maxSharedStrings {
				return domain.ErrPayloadTooLarge
			}
		case xml.CharData:
			if richText(stack[2:]) {
				return appendText(&value, v)
			}
		case xml.EndElement:
			if len(stack) == 2 {
				s := decodeEscapes(value.String())
				if utf8.RuneCountInString(s) > maxCellChars || len(s) > left {
					return domain.ErrPayloadTooLarge
				}
				left -= len(s)
				b.shared = append(b.shared, s)
				value.Reset()
			}
		}
		return nil
	})
}

// Keep whitespace and rich text runs exactly, excluding phonetic annotations.
func richText(path []string) bool {
	return len(path) == 1 && path[0] == "t" || len(path) == 2 && path[0] == "r" && path[1] == "t"
}

func appendText(dst *strings.Builder, v []byte) error {
	// UTF-16 surrogate pairs may take two seven-byte escapes.
	if dst.Len()+len(v) > 14*maxCellChars {
		return domain.ErrPayloadTooLarge
	}
	dst.Write(v)
	return nil
}

func cellColumn(ref string, row int) (int, error) {
	col, i := 0, 0
	for i < len(ref) && ref[i] >= 'A' && ref[i] <= 'Z' {
		col = col*26 + int(ref[i]-'A') + 1
		if col > maxColumns {
			return 0, domain.ErrPayloadTooLarge
		}
		i++
	}
	n, err := strconv.Atoi(ref[i:])
	if err != nil || col == 0 || n != row {
		return 0, domain.ErrInvalidInput
	}
	return col, nil
}

type sheetCell struct {
	kind, style       string
	formula, hasValue bool
	raw               strings.Builder
}

func (b *workbook) scanSheet(part string, l *sheetLayout, out *csvOutput) error {
	var row, col int
	var cell sheetCell
	return b.walk(part, "worksheet", maxWorksheetXML, func(stack []string, t xml.Token) error {
		depth := len(stack)
		if depth < 2 {
			return nil
		}
		if stack[1] == "cols" && depth == 3 && stack[2] == "col" {
			if e, ok := t.(xml.StartElement); ok && xmlTrue(attr(e, "", "hidden")) {
				l.hidden = true
			}
		}
		if stack[1] != "sheetData" || depth < 3 || stack[2] != "row" {
			return nil
		}
		if depth == 3 {
			if e, ok := t.(xml.StartElement); ok {
				next := row + 1
				if r := attr(e, "", "r"); r != "" {
					n, err := strconv.Atoi(r)
					if err != nil || n <= row {
						return domain.ErrInvalidInput
					}
					next = n
				}
				row, col = next, 0
				l.hidden = l.hidden || xmlTrue(attr(e, "", "hidden"))
			}
			return nil
		}
		if stack[3] != "c" {
			return nil
		}
		switch v := t.(type) {
		case xml.StartElement:
			if depth == 4 {
				next := col + 1
				if ref := attr(v, "", "r"); ref != "" {
					n, err := cellColumn(ref, row)
					if err != nil {
						return err
					}
					if n <= col {
						return domain.ErrInvalidInput
					}
					next = n
				}
				if next > maxColumns || l.cells >= maxSheetCells {
					return domain.ErrPayloadTooLarge
				}
				col = next
				l.cells++
				cell = sheetCell{kind: attr(v, "", "t"), style: attr(v, "", "s")}
			} else if depth == 5 {
				switch stack[4] {
				case "f":
					cell.formula = true
				case "v", "is":
					cell.hasValue = true
				}
			}
		case xml.CharData:
			if out != nil && depth >= 5 && (depth == 5 && stack[4] == "v" || stack[4] == "is" && richText(stack[5:])) {
				return appendText(&cell.raw, v)
			}
		case xml.EndElement:
			if depth != 4 || !cell.hasValue && !cell.formula {
				return nil
			}
			l.height, l.width = row, max(l.width, col)
			if row > maxRows || row*l.width > maxArea {
				return domain.ErrPayloadTooLarge
			}
			if out != nil {
				value, err := b.value(&cell, l)
				if err != nil {
					return err
				}
				return out.field(row, col, value)
			}
		}
		return nil
	})
}

func (b *workbook) value(c *sheetCell, l *sheetLayout) (string, error) {
	raw := c.raw.String()
	if c.formula {
		if !c.hasValue || raw == "" && c.kind != "str" {
			return "", sheetError("formula_without_cache")
		}
		l.cached = true
	}
	var text string
	switch c.kind {
	case "inlineStr", "str":
		text = decodeEscapes(raw)
	case "s":
		i, err := strconv.Atoi(strings.TrimSpace(raw))
		if err != nil || i < 0 || i >= len(b.shared) {
			return "", domain.ErrInvalidInput
		}
		text = b.shared[i]
	case "b":
		switch raw {
		case "1", "true":
			return "TRUE", nil
		case "0", "false":
			return "FALSE", nil
		}
		return "", domain.ErrInvalidInput
	case "d", "e":
		text = raw
	case "", "n":
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return "", nil
		}
		if len(raw) > maxCellChars {
			return "", domain.ErrPayloadTooLarge
		}
		if c.style != "" {
			i, err := strconv.Atoi(c.style)
			if err != nil || i < 0 || i >= max(1, len(b.styles)) {
				return "", domain.ErrInvalidInput
			}
			if len(b.styles) > 0 && b.styles[i] != plainNumber {
				if text, ok := excelDate(raw, b.styles[i], b.date1904); ok {
					return text, nil
				}
			}
		}
		return decimal(raw)
	default:
		return "", domain.ErrInvalidInput
	}
	if utf8.RuneCountInString(text) > maxCellChars {
		return "", domain.ErrPayloadTooLarge
	}
	safe := escapeFormulas(text)
	l.escaped = l.escaped || safe != text
	return safe, nil
}

// encoding/csv's UseCRLF also rewrites newlines inside fields. Only record
// boundaries use CRLF here. A lone empty field must not become a blank line.
type csvOutput struct {
	w               *bufio.Writer
	width, row, col int
}

func (o *csvOutput) finishRows(last int) error {
	for o.row <= last {
		if o.width == 1 && o.col == 0 {
			o.w.WriteString("\"\"")
		}
		for i := max(1, o.col); i < o.width; i++ {
			o.w.WriteByte(',')
		}
		if _, err := o.w.WriteString("\r\n"); err != nil {
			return err
		}
		o.row++
		o.col = 0
	}
	return nil
}

func (o *csvOutput) field(row, col int, s string) error {
	if err := o.finishRows(row - 1); err != nil {
		return err
	}
	for i := max(1, o.col); i < col; i++ {
		o.w.WriteByte(',')
	}
	o.col = col
	// ';' needs no quotes in RFC 4180, but readers that guess the separator, such as Filebox's
	// own CSV converter, would split the text.
	if s == "" && o.width == 1 || strings.ContainsAny(s, ",;\r\n\"") {
		o.w.WriteByte('"')
		o.w.WriteString(strings.ReplaceAll(s, "\"", "\"\""))
		return o.w.WriteByte('"')
	}
	_, err := o.w.WriteString(s)
	return err
}
