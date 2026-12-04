// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package admin

import (
	"encoding/json"
	"io"
	"net/http"
	"time"

	"github.com/Privasys/idp/internal/sessions"
)

// HandleEndSignIns handles POST /admin/sessions/end: every sign-in in a page
// made before a moment is ended (sessions.EndSignInsBefore).
//
//	Request: {"before": "2026-01-31T12:00:00Z", "keep": ["client-id"], "apply": false}
//	Response: the counts by client; without apply nothing is changed.
func HandleEndSignIns(s *sessions.Store, adminToken string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if adminToken == "" {
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		if !checkAdmin(w, r, adminToken) {
			return
		}
		var req struct {
			Before time.Time `json:"before"`
			Keep   []string  `json:"keep"`
			Apply  bool      `json:"apply"`
		}
		dec := json.NewDecoder(io.LimitReader(r.Body, 16*1024))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid request body")
			return
		}
		rep, err := s.EndSignInsBefore(req.Before, req.Keep, req.Apply)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, rep)
	}
}
