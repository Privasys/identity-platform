// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

// Package admin implements administrative endpoints for the IdP:
// role management and service account registration.
package admin

import (
	"encoding/json"
	"log"
	"net/http"
	"regexp"
	"strings"

	"github.com/Privasys/idp/internal/adminauth"
	"github.com/Privasys/idp/internal/store"
)

// HandleGetMetrics handles GET /admin/metrics — aggregate usage statistics (no PII).
func HandleGetMetrics(db *store.DB, adminToken string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !checkAdmin(w, r, adminToken) {
			return
		}

		metrics, err := db.GetMetrics()
		if err != nil {
			log.Printf("admin/metrics: failed: %v", err)
			writeError(w, http.StatusInternalServerError, "failed to get metrics")
			return
		}

		writeJSON(w, http.StatusOK, metrics)
	}
}

// HandleGrantRole handles POST /admin/roles — assign a role to a user.
//
//	Request: {"user_id": "...", "role": "privasys-platform:admin"}
//	Response: {"status": "ok"}
func HandleGrantRole(db *store.DB, adminToken string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !checkAdmin(w, r, adminToken) {
			return
		}

		var req struct {
			UserID string `json:"user_id"`
			Role   string `json:"role"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid request body")
			return
		}
		if req.UserID == "" || req.Role == "" {
			writeError(w, http.StatusBadRequest, "user_id and role are required")
			return
		}
		// An app's export role is granted only by its key's owner or a holder,
		// with their own Wallet card (internal/exportrole), never by this token.
		if isExportRole(req.Role) {
			writeError(w, http.StatusForbidden, "an export role is granted by the app key's owner in their wallet, not here")
			return
		}

		if err := db.GrantRole(req.UserID, req.Role, "admin"); err != nil {
			log.Printf("admin/roles: grant failed: %v", err)
			writeError(w, http.StatusInternalServerError, "failed to grant role")
			return
		}

		log.Printf("admin: granted role %q to user %s", req.Role, req.UserID)
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	}
}

// HandleRevokeRole handles DELETE /admin/roles — revoke a role from a user.
//
//	Request: {"user_id": "...", "role": "platform:manager"}
//	Response: {"status": "ok"}
func HandleRevokeRole(db *store.DB, adminToken string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !checkAdmin(w, r, adminToken) {
			return
		}

		var req struct {
			UserID string `json:"user_id"`
			Role   string `json:"role"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid request body")
			return
		}
		if req.UserID == "" || req.Role == "" {
			writeError(w, http.StatusBadRequest, "user_id and role are required")
			return
		}

		held, err := db.RevokeRole(req.UserID, req.Role)
		if err != nil {
			log.Printf("admin/roles: revoke failed: %v", err)
			writeError(w, http.StatusInternalServerError, "failed to revoke role")
			return
		}

		outcome := revokeOutcome(held)
		adminauth.Outcome(r.Context(), outcome)
		// An operator may still take an export role away in an emergency: the
		// removal goes in the app's grant chain, and the owner is told.
		if held && isExportRole(req.Role) && OnExportRoleRemoved != nil {
			OnExportRoleRemoved(req.UserID, req.Role)
		}
		if held {
			log.Printf("admin: revoked role %q from user %s", req.Role, req.UserID)
		} else {
			log.Printf("admin: role %q absent for user %s, nothing revoked", req.Role, req.UserID)
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "outcome": outcome})
	}
}

// OnExportRoleRemoved records an operator's removal of an export role
// (exportrole.Store.OperatorRemoved), set at start.
var OnExportRoleRemoved func(userID, role string)

// isExportRole: <audience>:app:<app id>:exporter, whatever the case or
// spacing a caller tries.
func isExportRole(role string) bool {
	r := strings.ToLower(strings.TrimSpace(role))
	return strings.HasSuffix(r, ":exporter") || strings.Contains(r, ":exporter:")
}

// platformRole matches a platform's own roles, <audience>:<name>. An app's or
// an account's role has more parts and never matches.
var platformRole = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*:(admin|manager|monitoring)$`)

// HandleListRoles handles GET /admin/roles with one of two parameters:
//
//	user_id  the roles of an account: {"user_id": "...", "roles": ["..."]}
//	role     who holds a platform's own role:
//	         {"role": "...", "holders": [{"user_id": "...", "service_account": false}]}
func HandleListRoles(db *store.DB, adminToken string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !checkAdmin(w, r, adminToken) {
			return
		}

		userID, role := r.URL.Query().Get("user_id"), r.URL.Query().Get("role")
		if (userID == "") == (role == "") {
			writeError(w, http.StatusBadRequest, "one query parameter required: user_id or role")
			return
		}
		if role != "" {
			if !platformRole.MatchString(role) {
				writeError(w, http.StatusBadRequest, "only the holders of a platform's admin, manager or monitoring role are listed")
				return
			}
			holders, err := db.RoleHolders(role)
			if err != nil {
				log.Printf("admin/roles: holders failed: %v", err)
				writeError(w, http.StatusInternalServerError, "failed to list holders")
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"role": role, "holders": holders})
			return
		}

		roles, err := db.GetRoles(userID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to list roles")
			return
		}
		if roles == nil {
			roles = []string{}
		}

		writeJSON(w, http.StatusOK, map[string]interface{}{
			"user_id": userID,
			"roles":   roles,
		})
	}
}

func checkAdmin(w http.ResponseWriter, r *http.Request, adminToken string) bool {
	if !adminauth.Allowed(r, adminToken) {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, status int, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

// BootstrapAdmin is the env var name for auto-granting the platform admin
// role to a user on startup.
const BootstrapAdmin = "IDP_BOOTSTRAP_ADMIN"

// MaybeBootstrapAdmin grants `privasys-platform:admin` to the user specified by
// IDP_BOOTSTRAP_ADMIN. The role is intentionally namespaced under the
// `privasys-platform` audience so that filterRolesByAudience surfaces it on
// tokens minted for that audience (e.g. management-service consumers). A
// previously-granted bare `platform:admin` is revoked to keep the legacy
// role from lingering in the DB.
func MaybeBootstrapAdmin(db *store.DB, sub string) {
	if sub == "" {
		return
	}
	if err := db.GrantRole(sub, "privasys-platform:admin", "bootstrap"); err != nil {
		log.Printf("bootstrap: failed to grant privasys-platform:admin to %s: %v", sub, err)
		return
	}
	// Best-effort cleanup of the legacy bare role granted by older builds.
	if _, err := db.RevokeRole(sub, "platform:admin"); err != nil {
		log.Printf("bootstrap: failed to revoke legacy platform:admin from %s: %v", sub, err)
	}
	log.Printf("bootstrap: granted privasys-platform:admin to %s", sub)
}
