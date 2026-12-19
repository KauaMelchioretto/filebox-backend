package httpapi

import (
	"net/http"

	"github.com/KauaMelchioretto/filebox-backend/internal/domain"
)

func (s *server) conversionTargets(w http.ResponseWriter, r *http.Request, sess domain.Session) {
	id, ok := s.id(w, r)
	if !ok {
		return
	}
	targets, err := s.Conversions.Targets(r.Context(), sess, id)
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
		Target string `json:"target_format"`
	}
	if err := decodeJSON(w, r, &in, false); err != nil {
		s.fail(w, err)
		return
	}
	if in.Target == "" {
		s.fail(w, domain.ErrInvalidInput)
		return
	}
	job, err := s.Conversions.Create(r.Context(), sess, bearer(r), id, in.Target)
	if err != nil {
		s.fail(w, err)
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
