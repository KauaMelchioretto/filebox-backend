package conversion

import (
	"encoding/xml"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/KauaMelchioretto/filebox-backend/internal/domain"
)

type numberKind int

const (
	plainNumber numberKind = iota
	dateOnly
	timeOnly
	dateTime
	duration

	// subsecond is added to a kind whose format shows fractions of a second.
	subsecond numberKind = 1 << 4
)

func builtinFormat(id int) numberKind {
	switch id {
	case 14, 15, 16, 17, 27, 28, 29, 30, 31, 34, 35, 36, 50, 51, 52, 53, 54, 55, 56, 57, 58:
		return dateOnly
	case 18, 19, 20, 21, 32, 33, 45:
		return timeOnly
	case 47:
		return timeOnly | subsecond
	case 22:
		return dateTime
	case 46:
		return duration
	}
	return plainNumber
}

// customFormat classifies a number format by its first section that formats a number. Sections
// of literal text only, such as the first of [=0]"-";dd/mm/yyyy, say nothing about the others.
func customFormat(code string) numberKind {
	code = strings.ToLower(code)
	for code != "" {
		kind, literal, rest := formatSection(code)
		if !literal {
			return kind
		}
		code = rest
	}
	return plainNumber
}

func formatSection(code string) (kind numberKind, literal bool, rest string) {
	var date, clock, month, elapsed, fraction, number bool
	i := 0
scan:
	for ; i < len(code); i++ {
		switch code[i] {
		case '"':
			i++
			for i < len(code) && code[i] != '"' {
				i++
			}
		case '\\', '_', '*':
			i++
		case '[':
			end := strings.IndexByte(code[i:], ']')
			if end < 0 {
				return plainNumber, false, ""
			}
			switch code[i+1 : i+end] {
			case "h", "hh", "m", "mm", "s", "ss":
				elapsed = true
			}
			i += end
		case ';':
			break scan
		case 'y', 'd':
			date = true
		case 'h', 's':
			clock = true
		case 'm':
			month = true
		case '.':
			fraction = fraction || (clock || elapsed) && i+1 < len(code) && code[i+1] == '0'
		case '0', '#', '?', '@':
			number = true
		case 'g': // General, or an era as in ggge"年"m"月"
			if strings.HasPrefix(code[i:], "general") {
				number = true
				i += len("eneral")
			}
		}
	}
	if i < len(code) {
		rest = code[i+1:]
	}
	switch {
	case elapsed:
		kind = duration
	case date && clock:
		kind = dateTime
	case clock:
		kind = timeOnly
	case date || month:
		kind = dateOnly
	default:
		return plainNumber, !number, rest
	}
	if fraction && kind != dateOnly {
		kind |= subsecond
	}
	return kind, false, rest
}

func (b *workbook) readStyles() error {
	if b.stylesPath == "" {
		return nil
	}
	formats := map[int]numberKind{}
	return b.walk(b.stylesPath, "styleSheet", maxMetadata, func(stack []string, t xml.Token) error {
		e, ok := t.(xml.StartElement)
		if !ok || len(stack) != 3 {
			return nil
		}
		custom := stack[1] == "numFmts" && stack[2] == "numFmt"
		if !custom && !(stack[1] == "cellXfs" && stack[2] == "xf") {
			return nil
		}
		id := 0
		if s := attr(e, "", "numFmtId"); s != "" {
			n, err := strconv.Atoi(s)
			if err != nil || n < 0 {
				return domain.ErrInvalidInput
			}
			id = n
		}
		if custom {
			if len(formats) >= maxStyles {
				return domain.ErrPayloadTooLarge
			}
			formats[id] = customFormat(attr(e, "", "formatCode"))
		} else {
			if len(b.styles) >= maxStyles {
				return domain.ErrPayloadTooLarge
			}
			kind, ok := formats[id]
			if !ok {
				kind = builtinFormat(id)
			}
			b.styles = append(b.styles, kind)
		}
		return nil
	})
}

// excelDate formats a serial number. ok is false when it is not a number or does not fit in a
// date, as when someone types 20240115 in a column formatted as date: Excel shows ##### there.
func excelDate(value string, kind numberKind, epoch1904 bool) (text string, ok bool) {
	n, err := strconv.ParseFloat(value, 64)
	if err != nil || math.IsNaN(n) || math.Abs(n) > 3_000_000 {
		return "", false
	}
	const day = 86_400_000 // milliseconds
	unit := 1000.0
	if kind&subsecond != 0 {
		unit = 1
	}
	kind &^= subsecond
	round := func(days float64) int64 { return int64(math.Round(days*day/unit) * unit) }
	if kind == duration {
		ms, sign := round(math.Abs(n)), ""
		if n < 0 && ms > 0 {
			sign = "-"
		}
		return sign + clockText(ms), true
	}
	days, ms := int(math.Floor(n)), round(n-math.Floor(n))
	if ms == day {
		ms = 0
		if kind != dateOnly {
			days++
		}
	}
	if kind == timeOnly {
		return clockText(ms), true
	}
	// Excel kept Lotus 1-2-3's fictitious leap day as serial 60.
	date := "1900-02-29"
	if epoch1904 || days != 60 {
		base := time.Date(1899, 12, 31, 0, 0, 0, 0, time.UTC)
		if epoch1904 {
			base = time.Date(1904, 1, 1, 0, 0, 0, 0, time.UTC)
		} else if days > 60 {
			days--
		}
		d := base.AddDate(0, 0, days)
		if d.Year() < 1 || d.Year() > 9999 {
			return "", false
		}
		date = d.Format(time.DateOnly)
	}
	if kind == dateTime {
		return date + "T" + clockText(ms), true
	}
	return date, true
}

func clockText(ms int64) string {
	s := fmt.Sprintf("%02d:%02d:%02d", ms/3_600_000, ms/60_000%60, ms/1000%60)
	if ms%1000 != 0 {
		s += strings.TrimRight(fmt.Sprintf(".%03d", ms%1000), "0")
	}
	return s
}

var decimalNumber = regexp.MustCompile(`^[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?$`)

// decimal expands scientific notation. Integers keep every digit. Excel stores 19.99 as
// 19.989999999999998, so a fraction is rounded to the 15 significant digits Excel shows.
func decimal(value string) (string, error) {
	if !decimalNumber.MatchString(value) {
		return "", domain.ErrInvalidInput
	}
	sign := ""
	if value[0] == '-' {
		sign = "-"
	}
	value = strings.TrimLeft(value, "+-")
	exp := 0
	if i := strings.IndexAny(value, "eE"); i >= 0 {
		n, err := strconv.Atoi(value[i+1:])
		if err != nil || n > 308 || n < -324 {
			return "", domain.ErrInvalidInput
		}
		value, exp = value[:i], n
	}
	whole, fraction, _ := strings.Cut(value, ".")
	digits := whole + fraction
	point := len(whole) + exp
	switch {
	case point < 0:
		whole = ""
		fraction = strings.Repeat("0", -point) + digits
	case point > len(digits):
		whole = digits + strings.Repeat("0", point-len(digits))
		fraction = ""
	default:
		whole, fraction = digits[:point], digits[point:]
	}
	whole = strings.TrimLeft(whole, "0")
	fraction = strings.TrimRight(fraction, "0")
	if fraction != "" && len(whole) < 15 && len(strings.TrimLeft(whole+fraction, "0")) > 15 {
		f, err := strconv.ParseFloat(sign+whole+"."+fraction, 64)
		if err != nil {
			return "", domain.ErrInvalidInput
		}
		return decimal(strconv.FormatFloat(f, 'e', 14, 64))
	}
	if whole == "" {
		whole = "0"
	}
	if fraction != "" {
		whole += "." + fraction
	}
	if len(sign)+len(whole) > maxCellChars {
		return "", domain.ErrPayloadTooLarge
	}
	return sign + whole, nil
}

func escapeUnit(s string) (rune, bool) {
	if len(s) < 7 || s[0] != '_' || s[1] != 'x' || s[6] != '_' {
		return 0, false
	}
	n, err := strconv.ParseUint(s[2:6], 16, 16)
	return rune(n), err == nil
}

// One pass preserves the literal _x0041_ encoded as _x005F_x0041_.
func decodeEscapes(s string) string {
	if !strings.Contains(s, "_x") {
		return s
	}
	var out strings.Builder
	for len(s) > 0 {
		r, ok := escapeUnit(s)
		if !ok {
			out.WriteByte(s[0])
			s = s[1:]
			continue
		}
		s = s[7:]
		if utf16.IsSurrogate(r) {
			if low, ok := escapeUnit(s); ok && utf16.DecodeRune(r, low) != utf8.RuneError {
				r = utf16.DecodeRune(r, low)
				s = s[7:]
			}
		}
		out.WriteRune(r)
	}
	return out.String()
}

// escapeFormulas puts an apostrophe before whatever a spreadsheet could run as a formula: at
// the start of the text and, because Excel splits CSV at ';' in many languages without
// honouring quotes in the middle of a line, after each separator inside it. Plain numbers are
// data and stay as they are.
func escapeFormulas(s string) string {
	var out strings.Builder
	if s != "" && strings.ContainsRune("\t\r\n", rune(s[0])) {
		out.WriteByte('\'')
	}
	for first := true; ; first = false {
		end := strings.IndexAny(s, ";\t\r\n")
		part := s
		if end >= 0 {
			part = s[:end]
		}
		content := part
		if !first {
			// Quotes there are read as an empty quoted text followed by the rest.
			content = strings.TrimLeft(part, "\" ")
		}
		if runsAsFormula(content) {
			out.WriteByte('\'')
		}
		out.WriteString(part)
		if end < 0 {
			return out.String()
		}
		out.WriteByte(s[end])
		s = s[end+1:]
	}
}

func runsAsFormula(s string) bool {
	r, _ := utf8.DecodeRuneInString(s)
	switch r {
	case '=', '@', '＝', '＋', '－', '＠':
		return true
	case '+', '-':
		return !decimalNumber.MatchString(s)
	}
	return false
}
