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
)

func builtinFormat(id int) numberKind {
	switch id {
	case 14, 15, 16, 17, 27, 28, 29, 30, 31, 34, 35, 36, 50, 51, 52, 53, 54, 55, 56, 57, 58:
		return dateOnly
	case 18, 19, 20, 21, 32, 33, 45, 47:
		return timeOnly
	case 22:
		return dateTime
	case 46:
		return duration
	}
	return plainNumber
}

func customFormat(code string) numberKind {
	code = strings.ToLower(code)
	var date, clock, month bool
	for i := 0; i < len(code); i++ {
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
				return plainNumber
			}
			switch code[i+1 : i+end] {
			case "h", "hh", "m", "mm", "s", "ss":
				return duration
			}
			i += end
		case ';':
			i = len(code)
		case 'y', 'd':
			date = true
		case 'h', 's':
			clock = true
		case 'm':
			month = true
		}
	}
	switch {
	case date && clock:
		return dateTime
	case clock:
		return timeOnly
	case date || month:
		return dateOnly
	default:
		return plainNumber
	}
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

func excelDate(value string, kind numberKind, epoch1904 bool) (string, error) {
	n, err := strconv.ParseFloat(value, 64)
	if err != nil || math.IsNaN(n) || math.Abs(n) > 3_000_000 {
		return "", domain.ErrInvalidInput
	}
	if kind == duration {
		seconds := int64(math.Round(math.Abs(n) * 86400))
		sign := ""
		if n < 0 {
			sign = "-"
		}
		return fmt.Sprintf("%s%02d:%02d:%02d", sign, seconds/3600, seconds/60%60, seconds%60), nil
	}
	days := int(math.Floor(n))
	seconds := int(math.Round((n - math.Floor(n)) * 86400))
	if seconds == 86400 && kind != dateOnly {
		days++
		seconds = 0
	}
	clock := fmt.Sprintf("%02d:%02d:%02d", seconds/3600, seconds/60%60, seconds%60)
	if kind == timeOnly {
		return clock, nil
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
		day := base.AddDate(0, 0, days)
		if day.Year() < 1 || day.Year() > 9999 {
			return "", domain.ErrInvalidInput
		}
		date = day.Format(time.DateOnly)
	}
	if kind == dateTime {
		return date + "T" + clock, nil
	}
	return date, nil
}

var decimalNumber = regexp.MustCompile(`^[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?$`)

// Expand scientific notation without rounding an integer through float64.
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

func dangerous(s string) bool {
	if s == "" {
		return false
	}
	r, _ := utf8.DecodeRuneInString(s)
	switch r {
	case '+', '-':
		return !decimalNumber.MatchString(s)
	case '=', '@', '＝', '＋', '－', '＠', '\t', '\r', '\n':
		return true
	}
	return false
}
