package conversion

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"encoding/xml"
	"io"
	"net/url"
	"path"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/KauaMelchioretto/filebox-backend/internal/app"
	"github.com/KauaMelchioretto/filebox-backend/internal/domain"
)

const (
	maxXLSXInput     = 4 << 20
	maxZipEntries    = 1024
	maxSheetCount    = 256
	maxSheetName     = 128
	maxMetadata      = 1 << 20
	maxWorksheetXML  = 12 << 20
	maxStringsXML    = 8 << 20
	maxInflated      = 32 << 20 // includes both passes over the selected worksheet
	maxXMLDepth      = 64
	maxXMLToken      = 256 << 10
	maxAttributes    = 128
	maxRelationships = 2048
	maxStyles        = 8192
	maxSharedStrings = 100_000
	maxStringBytes   = 4 << 20
	maxCellChars     = 32767
	maxRows          = 100_000
	maxColumns       = 16384
	maxSheetCells    = 200_000
	maxArea          = 2_000_000
	maxCSVBytes      = 16 << 20
)

type workbook struct {
	files                   map[string]*zip.File
	remaining               int64
	sheets                  []app.Worksheet
	parts                   map[int]string
	stylesPath, stringsPath string
	date1904                bool
	styles                  []numberKind
	shared                  []string
}

func workbookCodec(data []byte, option string, dst, diagnostics io.Writer) error {
	b, err := openWorkbook(data)
	if err != nil {
		return err
	}
	if option == "list" {
		return json.NewEncoder(dst).Encode(b.sheets)
	}
	index, err := strconv.Atoi(option)
	if err != nil || index < 0 {
		return domain.ErrInvalidInput
	}
	for _, sh := range b.sheets {
		if sh.Index != index {
			continue
		}
		if sh.Hidden {
			return sheetError("sheet_hidden")
		}
		warnings, err := b.export(b.parts[index], &cappedWriter{dst, maxCSVBytes})
		if err != nil {
			return err
		}
		return json.NewEncoder(diagnostics).Encode(warnings)
	}
	return sheetError("sheet_not_found")
}

// Check the directory itself before archive/zip allocates a File per record.
// These small packages need neither multi-disk nor ZIP64 directories.
func checkDirectory(data []byte) error {
	end := bytes.LastIndex(data, []byte("PK\x05\x06"))
	if end < 0 || len(data)-end < 22 {
		return domain.ErrInvalidInput
	}
	le := binary.LittleEndian
	footer := data[end:]
	count := int(le.Uint16(footer[10:]))
	if count > maxZipEntries {
		return domain.ErrPayloadTooLarge
	}
	offset := le.Uint32(footer[16:])
	if offset > uint32(end) || uint32(end)-offset != le.Uint32(footer[12:]) || len(footer) != 22+int(le.Uint16(footer[20:])) {
		return domain.ErrInvalidInput
	}
	start := int(offset)
	for range count {
		if end-start < 46 || string(data[start:start+4]) != "PK\x01\x02" {
			return domain.ErrInvalidInput
		}
		h := data[start:]
		start += 46 + int(le.Uint16(h[28:])) + int(le.Uint16(h[30:])) + int(le.Uint16(h[32:]))
	}
	if start != end {
		return domain.ErrInvalidInput
	}
	return nil
}

func openWorkbook(data []byte) (*workbook, error) {
	if len(data) > maxXLSXInput {
		return nil, domain.ErrPayloadTooLarge
	}
	if bytes.HasPrefix(data, []byte("\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1")) {
		// Compound file directory names are UTF-16LE.
		if bytes.Contains(data, []byte("E\x00n\x00c\x00r\x00y\x00p\x00t\x00e\x00d\x00P\x00a\x00c\x00k\x00a\x00g\x00e\x00")) {
			return nil, sheetError("password_protected")
		}
		return nil, domain.ErrInvalidInput
	}
	if err := checkDirectory(data); err != nil {
		return nil, err
	}
	z, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, domain.ErrInvalidInput
	}
	if len(z.File) > maxZipEntries {
		return nil, domain.ErrPayloadTooLarge
	}
	b := &workbook{files: make(map[string]*zip.File), remaining: maxInflated, parts: make(map[int]string)}
	for _, f := range z.File {
		if b.files[f.Name] != nil {
			return nil, domain.ErrInvalidInput
		}
		b.files[f.Name] = f
	}
	root, err := b.relationships("")
	if err != nil {
		return nil, err
	}
	book := root["officeDocument"]
	if book == "" {
		return nil, domain.ErrInvalidInput
	}
	rels, err := b.relationships(book)
	if err != nil {
		return nil, err
	}
	b.stylesPath, b.stringsPath = rels["styles"], rels["sharedStrings"]
	index := 0
	err = b.walk(book, "workbook", maxMetadata, func(stack []string, t xml.Token) error {
		e, ok := t.(xml.StartElement)
		if !ok {
			return nil
		}
		if len(stack) == 2 && stack[1] == "workbookPr" {
			b.date1904 = xmlTrue(attr(e, "", "date1904"))
		}
		if len(stack) != 3 || stack[1] != "sheets" || stack[2] != "sheet" {
			return nil
		}
		if index >= maxSheetCount {
			return domain.ErrPayloadTooLarge
		}
		pos := index
		index++
		id := relID(e)
		if rels["chart:"+id] != "" {
			return nil
		}
		part := rels["sheet:"+id]
		if b.files[part] == nil || part == "" {
			return domain.ErrInvalidInput
		}
		sh := app.Worksheet{Index: pos}
		switch attr(e, "", "state") {
		case "hidden", "veryHidden":
			sh.Hidden = true
		case "", "visible":
			sh.Name = decodeEscapes(attr(e, "", "name"))
			if sh.Name == "" {
				return domain.ErrInvalidInput
			}
			if utf8.RuneCountInString(sh.Name) > maxSheetName {
				return domain.ErrPayloadTooLarge
			}
		default:
			return domain.ErrInvalidInput
		}
		b.parts[pos] = part
		b.sheets = append(b.sheets, sh)
		return nil
	})
	if err != nil {
		return nil, err
	}
	if index == 0 {
		return nil, domain.ErrInvalidInput
	}
	for _, sh := range b.sheets {
		if !sh.Hidden {
			return b, nil
		}
	}
	return nil, sheetError("no_visible_sheet")
}

func (b *workbook) relationships(source string) (map[string]string, error) {
	name := "_rels/.rels"
	if source != "" {
		name = relsFor(source)
	}
	result := map[string]string{}
	ids := map[string]bool{}
	err := b.walk(name, "Relationships", maxMetadata, func(stack []string, t xml.Token) error {
		e, ok := t.(xml.StartElement)
		if !ok || len(stack) != 2 || stack[1] != "Relationship" {
			return nil
		}
		if len(ids) >= maxRelationships {
			return domain.ErrPayloadTooLarge
		}
		id := attr(e, "", "Id")
		if id == "" || ids[id] {
			return domain.ErrInvalidInput
		}
		ids[id] = true
		if strings.EqualFold(attr(e, "", "TargetMode"), "External") {
			return nil
		}
		kind := path.Base(attr(e, "", "Type"))
		switch kind {
		case "worksheet":
			kind = "sheet:" + id
		case "chartsheet":
			kind = "chart:" + id
		case "officeDocument", "styles", "sharedStrings":
		default:
			return nil
		}
		target := attr(e, "", "Target")
		if target == "" || result[kind] != "" {
			return domain.ErrInvalidInput
		}
		part := resolve(source, target)
		if b.files[part] == nil {
			decoded, err := url.PathUnescape(target)
			if err != nil {
				return domain.ErrInvalidInput
			}
			part = resolve(source, decoded)
		}
		result[kind] = part
		return nil
	})
	return result, err
}

func xmlTrue(s string) bool { return s == "1" || s == "true" }

// walk budgets actual decompressor reads, including decoder read-ahead.
// Reset the token allowance before Token so a single text node or attribute
// cannot grow encoding/xml's scratch space to the size of an entire part.
func (b *workbook) walk(name, root string, limit int64, visit func([]string, xml.Token) error) error {
	f := b.files[name]
	if f == nil {
		return domain.ErrInvalidInput
	}
	limit = min(limit, b.remaining)
	if f.UncompressedSize64 > uint64(limit) {
		return domain.ErrPayloadTooLarge
	}
	r, err := f.Open()
	if err != nil {
		return domain.ErrInvalidInput
	}
	defer r.Close()
	part := &io.LimitedReader{R: r, N: limit + 1}
	token := &io.LimitedReader{R: part}
	d := xml.NewDecoder(token)
	var stack []string
	seen := false
	for {
		token.N = maxXMLToken + 1
		t, err := d.Token()
		if part.N == 0 || token.N == 0 {
			return domain.ErrPayloadTooLarge
		}
		if err == io.EOF && seen && len(stack) == 0 {
			b.remaining -= limit + 1 - part.N
			return nil
		}
		if err != nil {
			return domain.ErrInvalidInput
		}
		switch e := t.(type) {
		case xml.Directive:
			// No DTDs or user-defined entities.
			return domain.ErrInvalidInput
		case xml.StartElement:
			if len(stack) >= maxXMLDepth || len(e.Attr) > maxAttributes {
				return domain.ErrPayloadTooLarge
			}
			if len(stack) == 0 {
				if seen || e.Name.Local != root {
					return domain.ErrInvalidInput
				}
				seen = true
			}
			stack = append(stack, e.Name.Local)
		case xml.CharData:
			if len(stack) == 0 && len(bytes.TrimSpace(bytes.TrimPrefix(e, []byte("\xef\xbb\xbf")))) != 0 {
				return domain.ErrInvalidInput
			}
		}
		if len(stack) > 0 {
			if err := visit(stack, t); err != nil {
				return err
			}
			if _, ok := t.(xml.EndElement); ok {
				stack = stack[:len(stack)-1]
			}
		}
	}
}
