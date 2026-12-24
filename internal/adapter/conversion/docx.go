package conversion

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"encoding/xml"
	"io"
	"io/fs"
	"mime/multipart"
	"net/http"
	"strings"
	"time"

	"github.com/KauaMelchioretto/filebox-backend/internal/domain"
)

// Validate the OOXML envelope and bound expansion before forwarding anything
// to the isolated LibreOffice service. Never extract archive paths locally.
func checkDOCX(data []byte) error {
	archive, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return domain.ErrInvalidInput
	}
	if len(archive.File) > 1024 {
		return domain.ErrPayloadTooLarge
	}
	left := uint64(maxDOCXExpanded)
	seen := make(map[string]bool)
	for _, f := range archive.File {
		name := f.Name
		if seen[name] || !fs.ValidPath(strings.TrimSuffix(name, "/")) || strings.ContainsAny(name, "\\:") ||
			strings.HasSuffix(strings.ToLower(name), "vbaproject.bin") || f.Flags&1 != 0 {
			return domain.ErrInvalidInput
		}
		seen[name] = true
		if f.UncompressedSize64 > left {
			return domain.ErrPayloadTooLarge
		}
		left -= f.UncompressedSize64
		if err := checkPart(f); err != nil {
			return err
		}
	}
	if !seen["[Content_Types].xml"] || !seen["word/document.xml"] || !seen["_rels/.rels"] {
		return domain.ErrInvalidInput
	}
	return nil
}

func checkPart(f *zip.File) error {
	r, err := f.Open()
	if err != nil {
		return domain.ErrInvalidInput
	}
	defer r.Close()
	if f.Name == "word/document.xml" {
		// Bound XML token allocation even if the first tag is malformed.
		dec := xml.NewDecoder(io.LimitReader(r, 64<<10))
		for {
			tok, err := dec.Token()
			if err != nil {
				return domain.ErrInvalidInput
			}
			root, ok := tok.(xml.StartElement)
			if !ok {
				continue
			}
			if root.Name.Local != "document" || (root.Name.Space != "http://schemas.openxmlformats.org/wordprocessingml/2006/main" &&
				root.Name.Space != "http://purl.oclc.org/ooxml/wordprocessingml/main") {
				return domain.ErrInvalidInput
			}
			break
		}
	}
	// archive/zip checks declared length and CRC as the entry reaches EOF.
	if _, err := io.Copy(io.Discard, r); err != nil {
		return domain.ErrInvalidInput
	}
	return nil
}

// prepareTimeout leaves time in the job for LibreOffice.
const prepareTimeout = 30 * time.Second

func (e Engine) pdf(ctx context.Context, data []byte, dst io.Writer) error {
	if e.OfficeURL == "" {
		return domain.ErrConverterUnavailable
	}
	if err := checkDOCX(data); err != nil {
		return err
	}
	if hasEmbeddings(data) {
		// Best effort. On failure the original still goes to the converter.
		var prepared bytes.Buffer
		limit, cancel := context.WithTimeout(ctx, prepareTimeout)
		err := runCodec(limit, "docx", data, &prepared)
		cancel()
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err == nil && prepared.Len() > 0 {
			data = prepared.Bytes()
		}
	}
	// A constant part name keeps the original filename out of service logs.
	var body bytes.Buffer
	body.Grow(len(data) + 512)
	form := multipart.NewWriter(&body)
	file, err := form.CreateFormFile("files", "document.docx")
	if err != nil {
		return err
	}
	if _, err = file.Write(data); err != nil {
		return err
	}
	if err = form.Close(); err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, e.OfficeURL+"/forms/libreoffice/convert", &body)
	if err != nil {
		return domain.ErrConverterUnavailable
	}
	req.Header.Set("Content-Type", form.FormDataContentType())
	// Bypass environment proxies and refuse redirects for plaintext input.
	client := http.Client{Transport: &http.Transport{DisableKeepAlives: true, DisableCompression: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		return domain.ErrConverterUnavailable
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusBadRequest:
		return domain.ErrInvalidInput
	// Gotenberg answers 422 when LibreOffice exceeds its memory limit.
	case http.StatusRequestEntityTooLarge, http.StatusUnprocessableEntity:
		return domain.ErrPayloadTooLarge
	case http.StatusGatewayTimeout, http.StatusRequestTimeout:
		return context.DeadlineExceeded
	case http.StatusOK:
	default:
		return domain.ErrConverterUnavailable
	}
	r := bufio.NewReader(resp.Body)
	header, err := r.Peek(5)
	if err != nil || string(header) != "%PDF-" {
		return domain.ErrConverterUnavailable
	}
	// Check the trailer too. A truncated response must abort the encrypted upload.
	var tail []byte
	buf := make([]byte, 32<<10)
	for {
		n, err := r.Read(buf)
		if n > 0 {
			if _, writeErr := dst.Write(buf[:n]); writeErr != nil {
				return writeErr
			}
			tail = append(tail, buf[max(0, n-64):n]...)
			if len(tail) > 64 {
				tail = tail[len(tail)-64:]
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return domain.ErrConverterUnavailable
		}
	}
	if !bytes.HasSuffix(bytes.TrimSpace(tail), []byte("%%EOF")) {
		return domain.ErrConverterUnavailable
	}
	return nil
}
