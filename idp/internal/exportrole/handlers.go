// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package exportrole

import (
	"encoding/json"
	"errors"
	"log"
	"net/http"
)

// Person resolves the caller to a person signed in to a platform: their
// account and the platform audience their token names. It refuses anything
// that is not a person's live sign-in (a service account, a wallet session, a
// token without a session), answering the request itself.
type Person func(w http.ResponseWriter, r *http.Request) (userID, audience string, ok bool)

// Handlers serves /app-roles/ for the portal and the CLI.
type Handlers struct {
	S      *Store
	Person Person
	// Started tells the granter's wallet a grant waits for its card.
	Started func(*Grant)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, err error) {
	code, msg := http.StatusInternalServerError, "internal error"
	switch {
	case errors.Is(err, ErrBadRequest):
		code, msg = http.StatusBadRequest, err.Error()
	case errors.Is(err, ErrForbidden):
		code, msg = http.StatusForbidden, "only the app key's owner or a holder of its export role may do this"
	case errors.Is(err, ErrNotFound):
		code, msg = http.StatusNotFound, "not found"
	case errors.Is(err, ErrConflict), errors.Is(err, ErrAnswered):
		code, msg = http.StatusConflict, err.Error()
	case errors.Is(err, ErrExpired):
		code, msg = http.StatusGone, err.Error()
	default:
		log.Printf("exportrole: %v", err)
	}
	writeJSON(w, code, map[string]string{"error": msg})
}

// List serves GET /app-roles/{app}/exporters.
func (h *Handlers) List(w http.ResponseWriter, r *http.Request) {
	user, aud, ok := h.Person(w, r)
	if !ok {
		return
	}
	l, err := h.S.List(aud, r.PathValue("app"), user)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, l)
}

// Start serves POST /app-roles/{app}/exporters {user_id, app_name}. The grant
// waits for the caller's own Wallet card.
func (h *Handlers) Start(w http.ResponseWriter, r *http.Request) {
	user, aud, ok := h.Person(w, r)
	if !ok {
		return
	}
	var body struct {
		UserID  string `json:"user_id"`
		AppName string `json:"app_name"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<10)).Decode(&body) != nil || body.UserID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "user_id is required"})
		return
	}
	g, err := h.S.Start(aud, r.PathValue("app"), body.AppName, user, body.UserID)
	if err != nil {
		writeErr(w, err)
		return
	}
	log.Printf("exportrole: grant %s started on app %s (by %s, for %s)", g.ID, g.AppID, user, g.Grantee)
	if h.Started != nil {
		h.Started(g)
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"grant": g.ID, "status": g.Status, "expires_at": g.ExpiresAt,
		"next": "approve it in your Privasys Wallet"})
}

// Status serves GET /app-roles/{app}/grants/{id}, to the grant's granter only.
func (h *Handlers) Status(w http.ResponseWriter, r *http.Request) {
	user, _, ok := h.Person(w, r)
	if !ok {
		return
	}
	g, err := h.S.Get(r.PathValue("id"), user)
	if err != nil || g.AppID != r.PathValue("app") {
		writeErr(w, ErrNotFound)
		return
	}
	writeJSON(w, http.StatusOK, g)
}

// Remove serves DELETE /app-roles/{app}/exporters/{user}[?with_granted=1].
func (h *Handlers) Remove(w http.ResponseWriter, r *http.Request) {
	user, aud, ok := h.Person(w, r)
	if !ok {
		return
	}
	removed, err := h.S.Remove(aud, r.PathValue("app"), user, r.PathValue("user"), r.URL.Query().Get("with_granted") == "1")
	if err != nil {
		writeErr(w, err)
		return
	}
	log.Printf("exportrole: removed %v from app %s (by %s)", removed, r.PathValue("app"), user)
	writeJSON(w, http.StatusOK, map[string]any{"removed": removed})
}
