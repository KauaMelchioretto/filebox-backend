package httpapi

import (
	"net/http"

	"github.com/KauaMelchioretto/filebox-backend/internal/app"
	"github.com/KauaMelchioretto/filebox-backend/internal/domain"
)

func (s *server) sheetRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /v1/documents/{id}/sheets", s.auth(s.documentSheets))
	mux.HandleFunc("POST /v1/convert/sheets", s.auth(s.fileSheets))
}

func (s *server) documentSheets(w http.ResponseWriter, r *http.Request, sess domain.Session) {
	id, ok := s.id(w, r)
	if !ok {
		return
	}
	sheets, err := s.Conversions.DocumentSheets(r.Context(), sess, id)
	s.writeSheets(w, sheets, err)
}

func (s *server) fileSheets(w http.ResponseWriter, r *http.Request, _ domain.Session) {
	if enc := r.Header.Get("Content-Encoding"); enc != "" && enc != "identity" {
		s.fail(w, domain.ErrUnsupportedEncoding)
		return
	}
	sheets, err := s.Conversions.FileSheets(r.Context(), r.URL.Query().Get("name"), r.ContentLength, r.Body)
	s.writeSheets(w, sheets, err)
}

func (s *server) writeSheets(w http.ResponseWriter, sheets []app.Worksheet, err error) {
	if err != nil {
		s.conversionFailure(w, err)
		return
	}
	visible := make([]app.Worksheet, 0, len(sheets))
	for _, sh := range sheets {
		if !sh.Hidden {
			visible = append(visible, sh)
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{"sheets": visible, "hidden_sheets": len(sheets) - len(visible)})
}
