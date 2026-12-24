package conversion

import (
	"archive/zip"
	"bytes"
	"encoding/xml"
	"errors"
	"image/png"
	"io"
	"path"
	"strings"
)

const (
	maxPreparedDOCX = 4 << 20
	maxDOCXExpanded = 24 << 20
	// Real documents stay far below these. Past them the original is sent, so
	// crafted XML cannot exhaust the memory shared with the API.
	maxStoryXML     = 4 << 20
	maxPackageXML   = 256 << 10
	maxDOCXRels     = 5000
	maxDOCXObjects  = 1000
	maxDOCXXMLDepth = 1000
)

var errDOCXMarkup = errors.New("unexpected DOCX markup")

// hasEmbeddings reports whether the archive carries OLE payloads, so ordinary
// documents skip prepareDOCX and reach the converter byte for byte.
func hasEmbeddings(data []byte) bool {
	archive, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return false
	}
	for _, f := range archive.File {
		if strings.HasPrefix(strings.ToLower(f.Name), "word/embeddings/") {
			return true
		}
	}
	return false
}

// prepareDOCX turns bitmaps pasted as OLE objects into plain PNG pictures.
// Word stores such a screenshot twice, uncompressed (the OLE payload and a WMF
// preview), and LibreOffice then needs more memory than the device has. Only
// the copy sent to the converter changes. Every other object, and anything
// this code does not fully recognize, is left as it was.
func prepareDOCX(data []byte, dst io.Writer) error {
	out, err := inlineBitmaps(data)
	if err != nil || out == nil || len(out) > maxPreparedDOCX || checkDOCX(out) != nil {
		out = data
	}
	_, err = dst.Write(out)
	return err
}

type docxPackage struct {
	files map[string]*zip.File
	// parts holds the replaced or added content. dropped lists removed parts.
	parts   map[string][]byte
	dropped map[string]bool
	rels    map[string][]relationship
	// kept lists previews that stay as they are, so each is inflated once.
	kept map[string]bool
}

type relationship struct {
	ID     string `xml:"Id,attr"`
	Type   string `xml:"Type,attr"`
	Target string `xml:"Target,attr"`
	Mode   string `xml:"TargetMode,attr"`
}

// inlineBitmaps returns nil when there is nothing to replace.
func inlineBitmaps(data []byte) ([]byte, error) {
	archive, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, err
	}
	p := docxPackage{
		files: map[string]*zip.File{}, parts: map[string][]byte{},
		dropped: map[string]bool{}, rels: map[string][]relationship{},
		kept: map[string]bool{},
	}
	for _, f := range archive.File {
		p.files[f.Name] = f
	}
	total := 0
	for name := range p.files {
		if strings.HasSuffix(name, ".rels") {
			if p.rels[name], err = p.readRels(name); err != nil {
				return nil, err
			}
			if total += len(p.rels[name]); total > maxDOCXRels {
				return nil, errDOCXMarkup
			}
		}
	}
	changed, pictures := false, false
	for _, f := range archive.File {
		if path.Dir(f.Name) != "word" || !strings.HasSuffix(f.Name, ".xml") {
			continue
		}
		c, added, err := p.inlineStory(f.Name)
		if err != nil {
			return nil, err
		}
		changed, pictures = changed || c, pictures || added
	}
	if !changed {
		return nil, nil
	}
	if pictures {
		if err := p.declarePNG(); err != nil {
			return nil, err
		}
	}
	p.dropOrphans()
	return p.write(archive)
}

// inlineStory rewrites one story part (document, header, footer, notes).
func (p *docxPackage) inlineStory(name string) (changed, added bool, err error) {
	relsName := relsFor(name)
	rels := map[string]relationship{}
	hasOLE := false
	for _, r := range p.rels[relsName] {
		if _, ok := rels[r.ID]; ok {
			return false, false, errDOCXMarkup
		}
		rels[r.ID] = r
		hasOLE = hasOLE || strings.HasSuffix(r.Type, "/oleObject")
	}
	if !hasOLE {
		return false, false, nil
	}
	body, err := p.readXML(name, maxStoryXML)
	if err != nil {
		return false, false, err
	}
	objects, refs, err := findObjects(body)
	if err != nil {
		return false, false, err
	}
	var edits []edit
	unlinked := map[string]int{}
	for _, o := range objects {
		if !p.internal(name, rels[o.ole], "/oleObject") || !p.internal(name, rels[o.picture], "/image") {
			continue
		}
		edits = append(edits, o.edits...)
		unlinked[o.ole]++
	}
	if len(edits) == 0 {
		return false, false, nil
	}
	// The object keeps its preview, now as an ordinary picture.
	pictures := map[string]bool{}
	for _, o := range objects {
		if unlinked[o.ole] > 0 {
			pictures[o.picture] = true
		}
	}
	var kept []relationship
	for _, r := range p.rels[relsName] {
		if n := unlinked[r.ID]; n > 0 && n == refs[r.ID] {
			p.dropped[resolve(name, r.Target)] = true
			continue
		}
		if pictures[r.ID] {
			if target, ok := p.addPNG(name, r.Target); ok {
				p.dropped[resolve(name, r.Target)] = true
				r.Target, added = target, true
			}
		}
		kept = append(kept, r)
	}
	p.rels[relsName] = kept
	p.parts[relsName] = marshalRels(kept)
	p.parts[name] = applyEdits(body, edits)
	return true, added, nil
}

// addPNG converts a preview and returns the new relationship target.
func (p *docxPackage) addPNG(story, target string) (string, bool) {
	name := resolve(story, target)
	if _, ok := p.parts[name+".png"]; ok {
		return target + ".png", true
	}
	if p.kept[name] || p.files[name+".png"] != nil {
		return "", false
	}
	p.kept[name] = true // until the conversion below succeeds
	wmf, err := p.read(name)
	if err != nil {
		return "", false
	}
	img, ok := wmfBitmap(wmf)
	if !ok {
		return "", false
	}
	var out bytes.Buffer
	if err := png.Encode(&out, img); err != nil {
		return "", false
	}
	delete(p.kept, name)
	p.parts[name+".png"] = out.Bytes()
	return target + ".png", true
}

func (p *docxPackage) internal(story string, r relationship, kind string) bool {
	return strings.HasSuffix(r.Type, kind) && !strings.EqualFold(r.Mode, "External") &&
		p.files[resolve(story, r.Target)] != nil
}

// dropOrphans keeps a part that any remaining relationship still uses.
func (p *docxPackage) dropOrphans() {
	for name, rels := range p.rels {
		// word/_rels/document.xml.rels describes word/document.xml.
		source := path.Join(path.Dir(path.Dir(name)), strings.TrimSuffix(path.Base(name), ".rels"))
		for _, r := range rels {
			if !strings.EqualFold(r.Mode, "External") {
				delete(p.dropped, resolve(source, r.Target))
			}
		}
	}
}

func (p *docxPackage) declarePNG() error {
	const name = "[Content_Types].xml"
	body, err := p.readXML(name, maxPackageXML)
	if err != nil {
		return err
	}
	dec := xml.NewDecoder(bytes.NewReader(body))
	at, prefix := int64(-1), ""
	for {
		start := dec.InputOffset()
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		e, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		if at < 0 {
			raw := rawName(body[start:dec.InputOffset()])
			if e.Name.Local != "Types" || bytes.HasSuffix(body[start:dec.InputOffset()], []byte("/>")) {
				return errDOCXMarkup
			}
			at, prefix = dec.InputOffset(), strings.TrimSuffix(raw, "Types")
		}
		if e.Name.Local == "Default" && strings.EqualFold(attr(e, "", "Extension"), "png") {
			return nil
		}
	}
	if at < 0 {
		return errDOCXMarkup
	}
	entry := `<` + prefix + `Default Extension="png" ContentType="image/png"/>`
	p.parts[name] = applyEdits(body, []edit{{at, at, entry}})
	return nil
}

func (p *docxPackage) write(archive *zip.Reader) ([]byte, error) {
	var out bytes.Buffer
	z := zip.NewWriter(&out)
	put := func(name string, body []byte) error {
		w, err := z.Create(name)
		if err == nil {
			_, err = w.Write(body)
		}
		return err
	}
	for _, f := range archive.File {
		if p.dropped[f.Name] {
			continue
		}
		var err error
		if body, ok := p.parts[f.Name]; ok {
			err = put(f.Name, body)
			delete(p.parts, f.Name)
		} else {
			err = z.Copy(f)
		}
		if err != nil {
			return nil, err
		}
	}
	for name, body := range p.parts {
		if err := put(name, body); err != nil {
			return nil, err
		}
	}
	if err := z.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

func (p *docxPackage) read(name string) ([]byte, error) {
	if body, ok := p.parts[name]; ok {
		return body, nil
	}
	f := p.files[name]
	if f == nil || f.UncompressedSize64 > maxDOCXExpanded {
		return nil, errDOCXMarkup
	}
	r, err := f.Open()
	if err != nil {
		return nil, err
	}
	defer r.Close()
	body := make([]byte, f.UncompressedSize64)
	_, err = io.ReadFull(r, body)
	return body, err
}

// readXML refuses parts whose parsing would need too much memory.
func (p *docxPackage) readXML(name string, limit uint64) ([]byte, error) {
	if f := p.files[name]; f == nil || f.UncompressedSize64 > limit {
		return nil, errDOCXMarkup
	}
	return p.read(name)
}

func (p *docxPackage) readRels(name string) ([]relationship, error) {
	body, err := p.readXML(name, maxPackageXML)
	if err != nil {
		return nil, err
	}
	var doc struct {
		Items []relationship `xml:"Relationship"`
	}
	err = xml.Unmarshal(body, &doc)
	return doc.Items, err
}

func relsFor(part string) string {
	return path.Join(path.Dir(part), "_rels", path.Base(part)+".rels")
}

func resolve(source, target string) string {
	if strings.HasPrefix(target, "/") {
		return strings.TrimPrefix(path.Clean(target), "/")
	}
	return path.Join(path.Dir(source), target)
}

func marshalRels(rels []relationship) []byte {
	var out bytes.Buffer
	out.WriteString(xml.Header + `<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">`)
	for _, r := range rels {
		out.WriteString("<Relationship")
		writeAttr(&out, "Id", r.ID)
		writeAttr(&out, "Type", r.Type)
		writeAttr(&out, "Target", r.Target)
		if r.Mode != "" {
			writeAttr(&out, "TargetMode", r.Mode)
		}
		out.WriteString("/>")
	}
	out.WriteString("</Relationships>")
	return out.Bytes()
}

func writeAttr(out *bytes.Buffer, name, value string) {
	out.WriteString(" " + name + `="`)
	_ = xml.EscapeText(out, []byte(value)) // bytes.Buffer never fails
	out.WriteByte('"')
}

// edit replaces body[from:to]. Edits are ordered and never overlap.
type edit struct {
	from, to int64
	text     string
}

func applyEdits(body []byte, edits []edit) []byte {
	var out bytes.Buffer
	out.Grow(len(body) + 128)
	at := int64(0)
	for _, e := range edits {
		out.Write(body[at:e.from])
		out.WriteString(e.text)
		at = e.to
	}
	out.Write(body[at:])
	return out.Bytes()
}

// oleObject is a w:object with the edits that make it a w:pict.
type oleObject struct {
	progID, ole, picture  string
	payloads, previewRefs int
	edits                 []edit
}

func (o oleObject) bitmap() bool {
	switch strings.ToLower(o.progID) {
	case "staticdib", "staticmetafile", "pbrush", "paint.picture":
		return o.payloads == 1 && o.previewRefs == 1 && o.ole != "" && o.picture != ""
	}
	return false
}

// findObjects lists the embedded bitmaps and counts each relationship id used
// in the part. It works on byte offsets so the rest of the XML stays intact.
func findObjects(body []byte) ([]oleObject, map[string]int, error) {
	dec := xml.NewDecoder(bytes.NewReader(body))
	refs := map[string]int{}
	var objects []oleObject
	var cur *oleObject
	depth, objectDepth, payloadDepth := 0, 0, 0
	var payloadStart int64
	for {
		start := dec.InputOffset()
		tok, err := dec.Token()
		if err == io.EOF {
			return objects, refs, nil
		}
		if err != nil {
			return nil, nil, err
		}
		end := dec.InputOffset()
		switch e := tok.(type) {
		case xml.StartElement:
			if depth++; depth > maxDOCXXMLDepth {
				return nil, nil, errDOCXMarkup
			}
			for _, a := range e.Attr {
				if isRelNS(a.Name.Space) {
					refs[a.Value]++
				}
			}
			switch {
			case e.Name.Local == "object" && isWordNS(e.Name.Space):
				if cur != nil {
					return nil, nil, errDOCXMarkup
				}
				cur, objectDepth = &oleObject{}, depth
				prefix := strings.TrimSuffix(rawName(body[start:end]), "object")
				var open bytes.Buffer
				open.WriteString("<" + prefix + "pict")
				for _, a := range e.Attr {
					if a.Name.Space == "xmlns" {
						writeAttr(&open, "xmlns:"+a.Name.Local, a.Value)
					} else if a.Name.Space == "" && a.Name.Local == "xmlns" {
						writeAttr(&open, "xmlns", a.Value)
					}
				}
				open.WriteByte('>')
				cur.edits = append(cur.edits, edit{start, end, open.String()})
			case cur != nil && e.Name.Local == "OLEObject" && e.Name.Space == officeNS:
				cur.payloads++
				cur.progID, cur.ole = attr(e, "", "ProgID"), relID(e)
				if attr(e, "", "Type") != "Embed" {
					cur.ole = ""
				}
				payloadStart, payloadDepth = start, depth
			case cur != nil && e.Name.Local == "imagedata" && e.Name.Space == vmlNS:
				cur.previewRefs++
				cur.picture = relID(e)
			}
		case xml.EndElement:
			if cur != nil && payloadDepth == depth {
				cur.edits = append(cur.edits, edit{payloadStart, end, ""})
				payloadDepth = 0
			}
			if cur != nil && objectDepth == depth {
				prefix := strings.TrimSuffix(strings.TrimPrefix(rawName(body[start:end]), "/"), "object")
				cur.edits = append(cur.edits, edit{start, end, "</" + prefix + "pict>"})
				if cur.bitmap() {
					objects = append(objects, *cur)
				}
				if len(objects) > maxDOCXObjects {
					return nil, nil, errDOCXMarkup
				}
				cur = nil
			}
			depth--
		}
	}
}

const (
	officeNS = "urn:schemas-microsoft-com:office:office"
	vmlNS    = "urn:schemas-microsoft-com:vml"
)

func isWordNS(ns string) bool {
	return ns == "http://schemas.openxmlformats.org/wordprocessingml/2006/main" ||
		ns == "http://purl.oclc.org/ooxml/wordprocessingml/main"
}

func isRelNS(ns string) bool {
	return ns == "http://schemas.openxmlformats.org/officeDocument/2006/relationships" ||
		ns == "http://purl.oclc.org/ooxml/officeDocument/relationships"
}

func attr(e xml.StartElement, space, local string) string {
	for _, a := range e.Attr {
		if a.Name.Space == space && a.Name.Local == local {
			return a.Value
		}
	}
	return ""
}

func relID(e xml.StartElement) string {
	for _, a := range e.Attr {
		if a.Name.Local == "id" && isRelNS(a.Name.Space) {
			return a.Value
		}
	}
	return ""
}

// rawName returns the prefixed name of a raw tag such as `<w:object a="b">`.
func rawName(tag []byte) string {
	name := bytes.TrimPrefix(tag, []byte("<"))
	if i := bytes.IndexAny(name[min(1, len(name)):], " \t\r\n/>"); i >= 0 {
		name = name[:i+1]
	}
	return string(name)
}
