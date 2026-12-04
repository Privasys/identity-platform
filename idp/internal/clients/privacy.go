// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package clients

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/Privasys/idp/internal/adminauth"
)

// SetPrivacyPolicy records the address of a client's privacy policy, which the
// wallet shows before a person shares details. An empty address clears it.
func (reg *Registry) SetPrivacyPolicy(clientID, address string) error {
	if address != "" {
		u, err := url.Parse(address)
		ascii := strings.IndexFunc(address, func(r rune) bool { return r <= 0x20 || r >= 0x7f }) < 0
		if err != nil || !ascii || len(address) > 500 || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
			return fmt.Errorf("the privacy policy must be an https address")
		}
	}
	res, err := reg.db.Exec("UPDATE clients SET privacy_policy_url = ? WHERE client_id = ?", address, clientID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("unknown client %q", clientID)
	}
	return nil
}

// HandleSetPrivacyPolicy sets the address of a client's privacy policy.
//
//	POST /clients/{id}/privacy-policy  {"url": "https://app.example/privacy"}   (admin token)
func HandleSetPrivacyPolicy(reg *Registry, adminToken string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !adminauth.Allowed(r, adminToken) {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		var req struct {
			URL *string `json:"url"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 16*1024)).Decode(&req); err != nil || req.URL == nil {
			http.Error(w, `{"error":"url is required"}`, http.StatusBadRequest)
			return
		}
		clientID := r.PathValue("id")
		if err := reg.SetPrivacyPolicy(clientID, *req.URL); err != nil {
			http.Error(w, `{"error":"`+strings.ReplaceAll(err.Error(), `"`, "'")+`"}`, http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"client_id": clientID, "privacy_policy_url": *req.URL})
	}
}
