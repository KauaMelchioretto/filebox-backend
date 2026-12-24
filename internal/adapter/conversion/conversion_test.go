package conversion

import (
	"archive/zip"
	"bytes"
	"errors"
	"image"
	"image/jpeg"
	"image/png"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/KauaMelchioretto/filebox-backend/internal/domain"
)

func TestImageRoundTrip(t *testing.T) {
	var in, jpg, out bytes.Buffer
	if err := png.Encode(&in, image.NewRGBA(image.Rect(0, 0, 8, 5))); err != nil {
		t.Fatal(err)
	}
	if err := convertNative("png", in.Bytes(), &jpg); err != nil {
		t.Fatal(err)
	}
	img, err := jpeg.Decode(bytes.NewReader(jpg.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	r, g, b, _ := img.At(1, 1).RGBA()
	if min(r, g, b) < 65000 {
		t.Fatal("alpha not composited onto white")
	}
	if err := convertNative("jpeg", jpg.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	result, err := png.Decode(&out)
	if err != nil || result.Bounds() != img.Bounds() {
		t.Fatalf("output: %v", err)
	}
	if err := convertNative("jpeg", in.Bytes(), io.Discard); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatal(err)
	}
	in.Reset()
	if err := png.Encode(&in, image.NewGray(image.Rect(0, 0, 8193, 1))); err != nil {
		t.Fatal(err)
	}
	if err := convertNative("png", in.Bytes(), io.Discard); !errors.Is(err, domain.ErrPayloadTooLarge) {
		t.Fatal(err)
	}
}

func TestText(t *testing.T) {
	for _, tt := range []struct{ source, in, want string }{
		{"txt", "*olá*\r\nlinha", "\\*olá\\*  \nlinha"},
		{"md", "# Título\n\n<script>alert(1)</script>", "<h1>Título</h1>"},
		{"html", "<h2>Texto</h2><p><strong>olá</strong></p><script>alert(1)</script>", "**olá**"},
	} {
		var out bytes.Buffer
		if err := convertNative(tt.source, []byte(tt.in), &out); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out.String(), tt.want) || strings.Contains(out.String(), "alert(1)") {
			t.Errorf("%s: %s", tt.source, out.String())
		}
	}
	for _, source := range []string{"txt", "md", "html", "csv"} {
		if err := convertNative(source, []byte{0, 255}, io.Discard); !errors.Is(err, domain.ErrInvalidInput) {
			t.Errorf("%s: %v", source, err)
		}
	}
}

func TestSpreadsheet(t *testing.T) {
	var out bytes.Buffer
	if err := convertNative("csv", []byte("\ufeffid;valor\n001;\"=2+3 & <x>\"\n"), &out); err != nil {
		t.Fatal(err)
	}
	z, err := zip.NewReader(bytes.NewReader(out.Bytes()), int64(out.Len()))
	if err != nil {
		t.Fatal(err)
	}
	f, err := z.Open("xl/worksheets/sheet1.xml")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	sheet, err := io.ReadAll(f)
	if err != nil {
		t.Fatal(err)
	}
	xml := string(sheet)
	if strings.Count(xml, `t="inlineStr"`) != 4 || !strings.Contains(xml, ">001<") || !strings.Contains(xml, "=2+3 &amp; &lt;x&gt;") || strings.Contains(xml, "<f>") {
		t.Fatal(xml)
	}
	// Linhas com quantidades diferentes de campos são comuns em exports reais.
	if err := convertNative("csv", []byte("a,b,c\n1,2\n3"), io.Discard); err != nil {
		t.Fatal(err)
	}
	if err := convertNative("csv", []byte("a,b\n1,\"2\n"), io.Discard); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatal(err)
	}
}

func TestOffice(t *testing.T) {
	var docx bytes.Buffer
	z := zip.NewWriter(&docx)
	for name, body := range map[string]string{"word/document.xml": `<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body/></w:document>`, "[Content_Types].xml": "<Types/>", "_rels/.rels": "<Relationships/>"} {
		w, err := z.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = io.WriteString(w, body); err != nil {
			t.Fatal(err)
		}
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	for _, pdf := range []string{"%PDF-1.7\nexample\n%%EOF\n", "%PDF-1.7\ntruncated", "invalid"} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/forms/libreoffice/convert" || r.Method != "POST" || r.Header.Get("Authorization") != "" {
				t.Errorf("unexpected request to %s", r.URL)
			}
			file, h, err := r.FormFile("files")
			if err != nil {
				t.Error(err)
				return
			}
			defer file.Close()
			b, err := io.ReadAll(file)
			if err != nil || h.Filename != "document.docx" || !bytes.Equal(b, docx.Bytes()) {
				t.Error("unexpected upload")
			}
			io.WriteString(w, pdf)
		}))
		e := Engine{OfficeURL: srv.URL}
		var out bytes.Buffer
		_, err := e.Convert(t.Context(), "docx", docx.Bytes(), nil, &out)
		srv.Close()
		if strings.Contains(pdf, "%%EOF") {
			if err != nil || out.String() != pdf {
				t.Fatalf("output %q %v", out.String(), err)
			}
		} else if !errors.Is(err, domain.ErrConverterUnavailable) {
			t.Fatalf("accepted truncated PDF: %v", err)
		}
	}
	if err := checkDOCX([]byte("bad zip")); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatal(err)
	}
	if (Engine{}).Supports("docx") {
		t.Fatal("advertised disabled converter")
	}
}
