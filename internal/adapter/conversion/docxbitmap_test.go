package conversion

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"fmt"
	"image/color"
	"image/png"
	"io"
	"maps"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/KauaMelchioretto/filebox-backend/internal/domain"
)

// The engine runs the codecs in a copy of the current executable.
func TestMain(m *testing.M) {
	if len(os.Args) == 3 && os.Args[1] == "convert" {
		os.Exit(RunCodec(os.Args[2], os.Stdin, os.Stdout))
	}
	os.Exit(m.Run())
}

const relTypes = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/"

// testDIB is a 3x2 bitmap: red, green, blue over white, black, gray.
func testDIB(bits int, topDown bool) []byte {
	rows := [][]color.RGBA{
		{{255, 0, 0, 255}, {0, 255, 0, 255}, {0, 0, 255, 255}},
		{{255, 255, 255, 255}, {0, 0, 0, 255}, {9, 9, 9, 255}},
	}
	height := int32(len(rows))
	if topDown {
		height = -height
	} else {
		slices.Reverse(rows)
	}
	var b bytes.Buffer
	put := func(v any) { _ = binary.Write(&b, binary.LittleEndian, v) }
	colors := uint32(0)
	if bits == 8 {
		colors = 6
	}
	for _, v := range []any{uint32(40), int32(3), height, uint16(1), uint16(bits), uint32(0), uint32(0), int32(0), int32(0), colors, uint32(0)} {
		put(v)
	}
	if bits == 8 {
		for _, row := range rows {
			for _, c := range row {
				b.Write([]byte{c.B, c.G, c.R, 0})
			}
		}
	}
	index := byte(0)
	for _, row := range rows {
		n := 0
		for _, c := range row {
			px := []byte{c.B, c.G, c.R, 0}[:max(bits/8, 1)]
			if bits == 8 {
				px[0] = index
				index++
			}
			b.Write(px)
			n += len(px)
		}
		b.Write(make([]byte, (4-n%4)%4))
	}
	return b.Bytes()
}

func wmfRecord(function uint16, args ...[]byte) []byte {
	body := bytes.Join(args, nil)
	b := binary.LittleEndian.AppendUint32(nil, uint32(6+len(body))/2)
	return append(binary.LittleEndian.AppendUint16(b, function), body...)
}

func words(v ...int16) []byte {
	var b []byte
	for _, x := range v {
		b = binary.LittleEndian.AppendUint16(b, uint16(x))
	}
	return b
}

func testWMF(records ...[]byte) []byte {
	header := words(1, 9, 0x300, 0, 0, 0, 0, 0, 0)
	return append(header, bytes.Join(append(records, wmfRecord(0)), nil)...)
}

func bitmapWMF(dib []byte) []byte {
	return testWMF(wmfRecord(0x020b, words(0, 0)), wmfRecord(0x020c, words(200, 300)),
		wmfRecord(0x0f43, words(0x20, 0xcc, 0, 2, 3, 0, 0, 200, 300, 0, 0), dib))
}

func object(progID, ole, picture string) string {
	return fmt.Sprintf(`<w:object w:dxaOrig="8310"><v:rect id="r" style="width:415pt;height:204pt"><v:imagedata r:id="%s"/></v:rect>`+
		`<o:OLEObject Type="Embed" ProgID="%s" ShapeID="r" DrawAspect="Content" r:id="%s"/></w:object>`, picture, progID, ole)
}

func story(root, body string) string {
	return "\ufeff" + `<?xml version="1.0" encoding="utf-8"?><w:` + root + ` xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"` +
		` xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" xmlns:v="urn:schemas-microsoft-com:vml"` +
		` xmlns:o="urn:schemas-microsoft-com:office:office">` + body + `</w:` + root + `>`
}

func relsXML(rels ...string) string {
	out := `<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">`
	for _, r := range rels {
		f := strings.Fields(r)
		out += fmt.Sprintf(`<Relationship Id="%s" Type="%s" Target="%s"/>`, f[0], relTypes+f[1], f[2])
	}
	return out + `</Relationships>`
}

func testDOCX(t *testing.T, parts map[string]string) []byte {
	t.Helper()
	all := map[string]string{
		"[Content_Types].xml": `<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="wmf" ContentType="image/x-wmf"/></Types>`,
		"_rels/.rels":         relsXML("d officeDocument word/document.xml"),
	}
	maps.Copy(all, parts)
	var out bytes.Buffer
	z := zip.NewWriter(&out)
	for _, name := range slices.Sorted(maps.Keys(all)) {
		w, err := z.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(w, all[name]); err != nil {
			t.Fatal(err)
		}
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func prepare(t *testing.T, data []byte) map[string]string {
	t.Helper()
	var out bytes.Buffer
	if err := convertNative("docx", data, &out); err != nil {
		t.Fatal(err)
	}
	if err := checkDOCX(out.Bytes()); err != nil {
		t.Fatalf("invalid output: %v", err)
	}
	z, err := zip.NewReader(bytes.NewReader(out.Bytes()), int64(out.Len()))
	if err != nil {
		t.Fatal(err)
	}
	parts := map[string]string{}
	for _, f := range z.File {
		r, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(r)
		if err != nil {
			t.Fatal(err)
		}
		r.Close()
		parts[f.Name] = string(b)
		if strings.HasSuffix(f.Name, ".xml") || strings.HasSuffix(f.Name, ".rels") {
			dec := xml.NewDecoder(bytes.NewReader(b))
			for err = nil; err == nil; {
				_, err = dec.Token()
			}
			if err != io.EOF {
				t.Fatalf("%s: %v", f.Name, err)
			}
		}
	}
	return parts
}

func TestDOCXBitmaps(t *testing.T) {
	const text = `<w:p><w:r><w:t>Olá &amp; até &#x1F600;</w:t></w:r></w:p>`
	got := prepare(t, testDOCX(t, map[string]string{
		"word/document.xml": story("document", `<w:body>`+text+object("StaticDib", "o1", "i1")+
			`<w:drawing><a:blip xmlns:a="a" r:embed="i2"/></w:drawing>`+object("Excel.Sheet.12", "o3", "i3")+`</w:body>`),
		"word/_rels/document.xml.rels": relsXML("i1 image media/image1.wmf", "o1 oleObject embeddings/oleObject1.bin",
			"i2 image media/photo.png", "i3 image media/image3.wmf", "o3 oleObject embeddings/sheet.bin"),
		"word/header1.xml":               story("hdr", object("PBrush", "o1", "i1")),
		"word/_rels/header1.xml.rels":    relsXML("i1 image /word/media/image4.wmf", "o1 oleObject embeddings/oleObject4.bin"),
		"word/media/image1.wmf":          string(bitmapWMF(testDIB(24, false))),
		"word/media/image3.wmf":          "sheet preview",
		"word/media/image4.wmf":          string(bitmapWMF(testDIB(8, true))),
		"word/media/photo.png":           "ordinary picture",
		"word/embeddings/oleObject1.bin": "payload", "word/embeddings/oleObject4.bin": "payload",
		"word/embeddings/sheet.bin": "sheet",
	}))
	for _, name := range []string{"word/embeddings/oleObject1.bin", "word/embeddings/oleObject4.bin", "word/media/image1.wmf", "word/media/image4.wmf"} {
		if _, ok := got[name]; ok {
			t.Errorf("%s was kept", name)
		}
	}
	doc := got["word/document.xml"]
	if want := `<w:pict><v:rect id="r" style="width:415pt;height:204pt"><v:imagedata r:id="i1"/></v:rect></w:pict>`; !strings.Contains(doc, want) ||
		!strings.Contains(doc, text) || !strings.Contains(doc, object("Excel.Sheet.12", "o3", "i3")) || strings.Contains(doc, "StaticDib") {
		t.Errorf("document: %s", doc)
	}
	if got["word/media/photo.png"] != "ordinary picture" || got["word/media/image3.wmf"] != "sheet preview" || got["word/embeddings/sheet.bin"] != "sheet" {
		t.Error("changed an unrelated part")
	}
	if r := got["word/_rels/document.xml.rels"]; !strings.Contains(r, `Target="media/image1.wmf.png"`) || strings.Contains(r, `"o1"`) || !strings.Contains(r, `"o3"`) {
		t.Errorf("relationships: %s", r)
	}
	if n := strings.Count(got["[Content_Types].xml"], `Extension="png"`); n != 1 {
		t.Errorf("png declared %d times", n)
	}
	for _, name := range []string{"word/media/image1.wmf.png", "word/media/image4.wmf.png"} {
		checkTestImage(t, name, got[name])
	}
}

func checkTestImage(t *testing.T, name, data string) {
	t.Helper()
	img, err := png.Decode(strings.NewReader(data))
	if err != nil {
		t.Errorf("%s: %v", name, err)
		return
	}
	var pixels []color.Color
	for y := range img.Bounds().Dy() {
		for x := range img.Bounds().Dx() {
			pixels = append(pixels, color.RGBAModel.Convert(img.At(x, y)))
		}
	}
	want := []color.Color{color.RGBA{255, 0, 0, 255}, color.RGBA{0, 255, 0, 255}, color.RGBA{0, 0, 255, 255},
		color.RGBA{255, 255, 255, 255}, color.RGBA{0, 0, 0, 255}, color.RGBA{9, 9, 9, 255}}
	if !slices.Equal(pixels, want) {
		t.Errorf("%s: %v", name, pixels)
	}
}

func TestDOCXBitmapsUntouched(t *testing.T) {
	parts := func(body string, rels ...string) map[string]string {
		return map[string]string{
			"word/document.xml":            story("document", body),
			"word/_rels/document.xml.rels": relsXML(rels...),
			"word/media/image1.wmf":        string(bitmapWMF(testDIB(24, false))),
			"word/embeddings/o.bin":        "payload",
		}
	}
	ole, image := "o1 oleObject embeddings/o.bin", "i1 image media/image1.wmf"
	malformed := parts(object("StaticDib", "o1", "i1"), ole, image)
	malformed["word/document.xml"] += "<"
	for name, in := range map[string]map[string]string{
		"spreadsheet":     parts(object("Excel.Sheet.12", "o1", "i1"), ole, image),
		"missing preview": parts(object("StaticDib", "o1", "i1"), ole, "i1 image media/none.wmf"),
		"missing payload": parts(object("StaticDib", "o1", "i1"), "o1 oleObject embeddings/none.bin", image),
		"no objects":      parts(`<w:body/>`, ole, image),
		"malformed":       malformed,
	} {
		data := testDOCX(t, in)
		var out bytes.Buffer
		if err := convertNative("docx", data, &out); err != nil || !bytes.Equal(out.Bytes(), data) {
			t.Errorf("%s: changed the document (%v)", name, err)
		}
	}
}

func TestDOCXSharedParts(t *testing.T) {
	// The spreadsheet still needs the payload and an unknown preview stays WMF.
	got := prepare(t, testDOCX(t, map[string]string{
		"word/document.xml":            story("document", object("StaticDib", "o1", "i1")+object("Excel.Sheet.12", "o1", "i1")),
		"word/_rels/document.xml.rels": relsXML("o1 oleObject embeddings/o.bin", "i1 image media/image1.wmf"),
		"word/media/image1.wmf":        "vector drawing",
		"word/embeddings/o.bin":        "payload",
	}))
	if got["word/embeddings/o.bin"] != "payload" || got["word/media/image1.wmf"] != "vector drawing" ||
		!strings.Contains(got["word/_rels/document.xml.rels"], `"o1"`) || strings.Count(got["word/document.xml"], "OLEObject") != 1 {
		t.Errorf("lost a shared part: %v", got)
	}
}

func TestWMFBitmap(t *testing.T) {
	for _, bits := range []int{8, 24, 32} {
		for _, topDown := range []bool{false, true} {
			img, ok := wmfBitmap(bitmapWMF(testDIB(bits, topDown)))
			if !ok {
				t.Fatalf("%d bits, top-down %v: rejected", bits, topDown)
			}
			var out bytes.Buffer
			if err := png.Encode(&out, img); err != nil {
				t.Fatal(err)
			}
			checkTestImage(t, fmt.Sprint(bits, topDown), out.String())
		}
	}
	ext, dib := wmfRecord(0x020c, words(200, 300)), testDIB(24, false)
	blit := func(args ...int16) []byte { return wmfRecord(0x0f43, words(args...), dib) }
	whole := blit(0x20, 0xcc, 0, 2, 3, 0, 0, 200, 300, 0, 0)
	compressed := slices.Clone(dib)
	compressed[16] = 1
	huge := slices.Clone(dib)
	binary.LittleEndian.PutUint32(huge[4:], 1<<31-1)
	minHeight := slices.Clone(dib)
	binary.LittleEndian.PutUint32(minHeight[8:], 1<<31)
	for name, wmf := range map[string][]byte{
		"empty":        nil,
		"no picture":   testWMF(ext),
		"two pictures": testWMF(ext, whole, whole),
		"with text":    testWMF(ext, whole, wmfRecord(0x0a32, words(0, 0, 0, 0))),
		"cropped":      testWMF(ext, blit(0x20, 0xcc, 0, 1, 3, 0, 0, 200, 300, 0, 0)),
		"partial":      testWMF(ext, blit(0x20, 0xcc, 0, 2, 3, 0, 0, 100, 300, 0, 0)),
		"other rop":    testWMF(ext, blit(0x46, 0x66, 0, 2, 3, 0, 0, 200, 300, 0, 0)),
		"compressed":   bitmapWMF(compressed),
		"huge":         bitmapWMF(huge),
		"min height":   bitmapWMF(minHeight),
		"short pixels": bitmapWMF(dib[:len(dib)-2]),
		"truncated":    bitmapWMF(dib)[:80],
	} {
		if _, ok := wmfBitmap(wmf); ok {
			t.Errorf("%s: accepted", name)
		}
	}
}

func FuzzWMFBitmap(f *testing.F) {
	f.Add(bitmapWMF(testDIB(24, false)))
	f.Add(bitmapWMF(testDIB(8, true)))
	f.Fuzz(func(t *testing.T, data []byte) {
		if img, ok := wmfBitmap(data); ok {
			if err := png.Encode(io.Discard, img); err != nil {
				t.Fatal(err)
			}
		}
	})
}

func TestOfficeBitmaps(t *testing.T) {
	data := testDOCX(t, map[string]string{
		"word/document.xml":            story("document", object("StaticDib", "o1", "i1")),
		"word/_rels/document.xml.rels": relsXML("o1 oleObject embeddings/o.bin", "i1 image media/image1.wmf"),
		"word/media/image1.wmf":        string(bitmapWMF(testDIB(24, false))),
		"word/embeddings/o.bin":        "payload",
	})
	status := http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		file, _, err := r.FormFile("files")
		if err != nil {
			t.Error(err)
			return
		}
		defer file.Close()
		b, err := io.ReadAll(file)
		if err != nil || checkDOCX(b) != nil || hasEmbeddings(b) {
			t.Error("the bitmap reached the converter as an embedded object")
		}
		w.WriteHeader(status)
		io.WriteString(w, "%PDF-1.7\n%%EOF\n")
	}))
	defer srv.Close()
	for code, want := range map[int]error{200: nil, 400: domain.ErrInvalidInput, 422: domain.ErrPayloadTooLarge, 500: domain.ErrConverterUnavailable} {
		status = code
		if _, err := (Engine{OfficeURL: srv.URL}).Convert(t.Context(), "docx", data, nil, io.Discard); !errors.Is(err, want) {
			t.Errorf("status %d: %v", code, err)
		}
	}
}

func TestDOCXSharedAcrossStories(t *testing.T) {
	// The header still uses the parts that the document no longer needs.
	rels := relsXML("o1 oleObject embeddings/o.bin", "i1 image media/image1.wmf")
	wmf := string(bitmapWMF(testDIB(24, false)))
	got := prepare(t, testDOCX(t, map[string]string{
		"word/document.xml":            story("document", object("StaticMetafile", "o1", "i1")),
		"word/_rels/document.xml.rels": rels,
		"word/header1.xml":             story("hdr", object("Excel.Sheet.12", "o1", "i1")),
		"word/_rels/header1.xml.rels":  rels,
		"word/media/image1.wmf":        wmf,
		"word/embeddings/o.bin":        "payload",
	}))
	if got["word/embeddings/o.bin"] != "payload" || got["word/media/image1.wmf"] != wmf || got["word/_rels/header1.xml.rels"] != rels {
		t.Error("lost a part the header uses")
	}
	checkTestImage(t, "document picture", got["word/media/image1.wmf.png"])
}

func TestDOCXBitmapLimits(t *testing.T) {
	const ole, image = "o1 oleObject embeddings/o.bin", "i1 image media/image1.wmf"
	one := object("StaticDib", "o1", "i1")
	for name, in := range map[string][2]string{
		"many objects":       {strings.Repeat(one, maxDOCXObjects+1), relsXML(ole, image)},
		"large story":        {one + strings.Repeat("<w:object/>", maxStoryXML/11), relsXML(ole, image)},
		"deep story":         {one + strings.Repeat("<w:p>", maxDOCXXMLDepth) + strings.Repeat("</w:p>", maxDOCXXMLDepth), relsXML(ole, image)},
		"repeated ids":       {one, relsXML(ole, image, image)},
		"large relationship": {one, relsXML(ole, image) + strings.Repeat(" ", maxPackageXML)},
	} {
		data := testDOCX(t, map[string]string{
			"word/document.xml": story("document", in[0]), "word/_rels/document.xml.rels": in[1],
			"word/media/image1.wmf": string(bitmapWMF(testDIB(24, false))), "word/embeddings/o.bin": "payload",
		})
		var out bytes.Buffer
		if err := prepareDOCX(data, &out); err != nil || !bytes.Equal(out.Bytes(), data) {
			t.Errorf("%s: did not keep the original (%v)", name, err)
		}
	}
}

func TestOfficeKeepsOriginalWhenPreparationFails(t *testing.T) {
	// Over the codec's input limit, so the child process fails.
	noise := make([]byte, 7<<20)
	rand.NewChaCha8([32]byte{}).Read(noise)
	data := testDOCX(t, map[string]string{"word/document.xml": story("document", ""), "word/embeddings/o.bin": string(noise)})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		file, _, err := r.FormFile("files")
		if err != nil {
			t.Error(err)
			return
		}
		defer file.Close()
		if b, err := io.ReadAll(file); err != nil || !bytes.Equal(b, data) {
			t.Error("the converter did not receive the original")
		}
		io.WriteString(w, "%PDF-1.7\n%%EOF\n")
	}))
	defer srv.Close()
	if _, err := (Engine{OfficeURL: srv.URL}).Convert(t.Context(), "docx", data, nil, io.Discard); err != nil {
		t.Error(err)
	}
}
