// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package clients

import (
	"crypto/subtle"
	"encoding/json"
	"net/http"
	"strings"
)

// HandleClientAppsRead serves GET /internal/clients/{id}/apps for the control
// plane: the attested apps a client stands for, so an owner's binding of an
// app to a client can be checked against the IdP. Read-only, under the
// control plane's own token (IDP_MGMT_TOKEN), never the admin token. With no
// token configured it refuses every call; the comparison is constant-time.
//
//	200 {"client_id": "...", "app_ids": ["<32 lowercase hex>", ...]}
//	401 a missing or wrong token, or none configured
//	404 a client the registry does not hold (origin clients are never stored)
func HandleClientAppsRead(reg *Registry, mgmtToken string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !mgmtTokenOK(r, mgmtToken) {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		id := r.PathValue("id")
		var found int
		if id == "" || IsOriginClientID(id) || reg.db.QueryRow("SELECT 1 FROM clients WHERE client_id = ?", id).Scan(&found) != nil {
			http.Error(w, `{"error":"client not found"}`, http.StatusNotFound)
			return
		}
		ids := reg.AppIDsOf(id)
		if ids == nil {
			ids = []string{}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(struct {
			ClientID string   `json:"client_id"`
			AppIDs   []string `json:"app_ids"`
		}{id, ids})
	}
}

// mgmtTokenOK checks a Bearer token against the control plane's token,
// refusing when none is configured.
func mgmtTokenOK(r *http.Request, mgmtToken string) bool {
	if mgmtToken == "" {
		return false
	}
	got, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	return ok && subtle.ConstantTimeCompare([]byte(got), []byte(mgmtToken)) == 1
}
