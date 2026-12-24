package httpapi

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/KauaMelchioretto/filebox-backend/internal/app"
	"github.com/KauaMelchioretto/filebox-backend/internal/domain"
)

const converterNotConfigured = "converter_not_configured"

func (s *server) conversionTargets(w http.ResponseWriter, r *http.Request, sess domain.Session) {
	id, ok := s.id(w, r)
	if !ok {
		return
	}
	targets, err := s.Conversions.Targets(r.Context(), sess, id)
	if errors.Is(err, domain.ErrConverterNotConfigured) {
		writeJSON(w, http.StatusOK, map[string]any{"targets": targets, "unavailable_reason": converterNotConfigured})
		return
	}
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"targets": targets})
}

func (s *server) createConversion(w http.ResponseWriter, r *http.Request, sess domain.Session) {
	id, ok := s.id(w, r)
	if !ok {
		return
	}
	var in struct {
		Target string          `json:"target_format"`
		Sheet  json.RawMessage `json:"sheet"`
	}
	if err := decodeJSON(w, r, &in, false); err != nil {
		s.fail(w, err)
		return
	}
	if in.Target == "" {
		s.fail(w, domain.ErrInvalidInput)
		return
	}
	var sheet *int
	if in.Sheet != nil && (json.Unmarshal(in.Sheet, &sheet) != nil || sheet == nil || *sheet < 0) {
		s.fail(w, domain.ErrInvalidInput)
		return
	}
	job, err := s.Conversions.Create(r.Context(), sess, bearer(r), id, in.Target, sheet)
	if err != nil {
		s.conversionFailure(w, err)
		return
	}
	w.Header().Set("Location", "/v1/conversions/"+job.ID)
	writeJSON(w, http.StatusAccepted, conversionJSON(job))
}

func (s *server) getConversion(w http.ResponseWriter, r *http.Request, sess domain.Session) {
	id, ok := s.id(w, r)
	if !ok {
		return
	}
	job, err := s.Conversions.Get(r.Context(), sess, id)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, conversionJSON(job))
}

func conversionJSON(j domain.Conversion) map[string]any {
	out := map[string]any{"id": j.ID, "source_document_id": j.SourceID, "target_format": j.Target, "status": j.Status, "created_at": j.CreatedAt}
	if j.Sheet != nil {
		out["sheet"] = *j.Sheet
	}
	if len(j.Warnings) > 0 {
		out["warnings"] = j.Warnings
	}
	if !j.StartedAt.IsZero() {
		out["started_at"] = j.StartedAt
	}
	if !j.FinishedAt.IsZero() {
		out["finished_at"] = j.FinishedAt
	}
	if j.Status == domain.Succeeded {
		out["output_document_id"] = j.ID
	}
	if j.Status == domain.Failed {
		out["error_code"] = j.ErrorCode
	}
	return out
}

func (s *server) conversionFormats(w http.ResponseWriter, r *http.Request, sess domain.Session) {
	list := s.Conversions.Formats()
	out := make([]map[string]any, 0, len(list))
	for _, f := range list {
		out = append(out, map[string]any{"source": f.Source, "target": f.Target, "max_bytes": f.MaxBytes, "available": f.Available})
	}
	writeJSON(w, http.StatusOK, map[string]any{"formats": out})
}

// convertDirect converts the request body and returns the result without
// storing either file. Query: name (with the source extension) and target.
func (s *server) convertDirect(w http.ResponseWriter, r *http.Request, sess domain.Session) {
	if enc := r.Header.Get("Content-Encoding"); enc != "" && enc != "identity" {
		s.fail(w, domain.ErrUnsupportedEncoding)
		return
	}
	q := r.URL.Query()
	var sheet *int
	if q.Has("sheet") {
		index, err := strconv.Atoi(q.Get("sheet"))
		if err != nil || index < 0 || len(q["sheet"]) != 1 {
			s.fail(w, domain.ErrInvalidInput)
			return
		}
		sheet = &index
	}
	res, err := s.Conversions.ConvertDirect(r.Context(), q.Get("name"), q.Get("target"), r.ContentLength, r.Body, sheet)
	if r.Context().Err() != nil {
		return
	}
	if err != nil {
		s.conversionFailure(w, err)
		return
	}
	defer clear(res.Data)
	h := w.Header()
	if len(res.Warnings) > 0 {
		h.Set("X-Conversion-Warnings", strings.Join(res.Warnings, ","))
	}
	h.Set("Content-Type", "application/octet-stream")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Disposition", contentDisposition(res.Name))
	h.Set("Content-Length", strconv.Itoa(len(res.Data)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(res.Data)
}

func (s *server) conversionFailure(w http.ResponseWriter, err error) {
	var failed *app.ConversionFailedError
	if errors.As(err, &failed) {
		status := http.StatusUnprocessableEntity
		switch failed.Code {
		case "limit_exceeded":
			status = http.StatusRequestEntityTooLarge
		case "timeout":
			status = http.StatusGatewayTimeout
		case "converter_unavailable":
			status = http.StatusServiceUnavailable
		case "conversion_failed":
			status = http.StatusInternalServerError
			s.log.Warn("conversion failed")
		}
		writeProblem(w, status, failed.Code, http.StatusText(status), "conversion failed")
		return
	}
	s.fail(w, err)
}
