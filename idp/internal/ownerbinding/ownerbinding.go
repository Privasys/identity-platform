// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

// Package ownerbinding serves POST /session/owner-binding: an IdP-signed
// statement that the signed-in person's subject at an allow-listed site
// belongs to their account (tokens/owner_binding.go). A site that keeps vault
// keys owned by the account (Drive) verifies it once when it creates the
// person's key, and records the account then. It is minted on this call only,
// never alongside a sign-in or a token.
package ownerbinding

import (
	"encoding/json"
	"io"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/Privasys/idp/internal/clients"
	"github.com/Privasys/idp/internal/sessions"
	"github.com/Privasys/idp/internal/tokens"
)

// PerSessionPerHour bounds the statements one session can ask for.
const PerSessionPerHour = 5

// Handler serves the route.
type Handler struct {
	iss      *tokens.Issuer
	reg      *clients.Registry
	sessions *sessions.Store
	allowed  map[string]bool
	now      func() time.Time

	mu   sync.Mutex
	seen map[string][]time.Time // sid -> recent issue times
}

// New makes the handler. allowed lists the clients that may ask (the
// IDP_OWNER_BINDING_CLIENTS setting); with none, every call is refused.
func New(iss *tokens.Issuer, reg *clients.Registry, st *sessions.Store, allowed []string) *Handler {
	h := &Handler{iss: iss, reg: reg, sessions: st, allowed: map[string]bool{}, now: time.Now, seen: map[string][]time.Time{}}
	for _, c := range allowed {
		if c = strings.TrimSpace(c); c != "" {
			h.allowed[c] = true
		}
	}
	return h
}

func refuse(w http.ResponseWriter, status int, msg, client, why string) {
	// Names and outcomes only: never a subject, an account or a token.
	log.Printf("owner-binding: refused (%s) client=%q", why, client)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

// ServeHTTP answers POST /session/owner-binding {"app_id": "<32 hex>"} with
// {"statement": "...", "expires_in": 300}.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	bearer, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || bearer == "" {
		refuse(w, http.StatusUnauthorized, "unauthorized", "", "no bearer")
		return
	}
	claims, err := h.iss.VerifyAccessToken(bearer)
	if err != nil {
		refuse(w, http.StatusUnauthorized, "unauthorized", "", "token")
		return
	}
	sid, _ := claims["sid"].(string)
	issued, _ := claims[tokens.ClaimSubjectAsIssued].(string)
	account, _ := claims["sub"].(string)
	if sid == "" || issued == "" || account == "" {
		refuse(w, http.StatusUnauthorized, "a session's own sign-in is required", "", "no session")
		return
	}
	sess, err := h.sessions.Get(sid)
	if err != nil || sess.RevokedAt != nil || h.now().After(sess.ExpiresAt) || sess.UserID != account {
		refuse(w, http.StatusUnauthorized, "a live session is required", "", "session")
		return
	}
	// The session's client is the bearer's client: API-key, app-key and spend
	// sessions name their own kinds, so they are never on the list.
	client := sess.ClientID
	if !h.allowed[client] {
		refuse(w, http.StatusForbidden, "this client cannot ask for an owner binding", client, "not listed")
		return
	}
	var req struct {
		AppID string `json:"app_id"`
		// For: "app" (the default) makes the statement out to the site;
		// "control-plane" makes it out to the control plane, which accepts it
		// on data-keys/grant only.
		For string `json:"for"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
		refuse(w, http.StatusBadRequest, "app_id is required", client, "body")
		return
	}
	forCP := false
	switch req.For {
	case "", "app":
	case "control-plane":
		forCP = true
	default:
		refuse(w, http.StatusBadRequest, "for is app or control-plane", client, "for")
		return
	}
	app := clients.NormaliseAppID(req.AppID)
	standsFor := false
	for _, id := range h.reg.AppIDsOf(client) {
		standsFor = standsFor || (app != "" && id == app)
	}
	if !standsFor {
		refuse(w, http.StatusForbidden, "this client does not stand for that app", client, "app")
		return
	}
	sector := h.reg.SectorOf(client)
	if sector == "" || sector == tokens.UnusableSector {
		refuse(w, http.StatusConflict, "this client does not have its own subjects", client, "shared")
		return
	}
	// The bearer's subject must be this client's subject for this account:
	// a token of the same person at another client never names Drive's.
	if want := h.iss.SubjectFor(account, sector); want == "" || want != issued {
		refuse(w, http.StatusForbidden, "this token is not this client's", client, "subject")
		return
	}
	if !h.take(sid) {
		refuse(w, http.StatusTooManyRequests, "too many owner bindings for this session", client, "rate")
		return
	}
	statement, _, err := h.iss.IssueOwnerBinding(tokens.OwnerBinding{AppID: app, AppSub: issued, Account: account, ForControlPlane: forCP, SID: sid})
	if err != nil {
		refuse(w, http.StatusInternalServerError, "internal error", client, "issue")
		return
	}
	kind := "app"
	if forCP {
		kind = "control-plane"
	}
	log.Printf("owner-binding: issued client=%q app=%s for=%s", client, app, kind)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(map[string]any{"statement": statement, "expires_in": int(tokens.OwnerBindingTTL.Seconds())})
}

// take records one statement for the session, or refuses past the limit.
// Every call also forgets what is older than an hour, for every session, so
// the map holds only the last hour's sessions.
func (h *Handler) take(sid string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := h.now()
	for id, times := range h.seen {
		recent := times[:0]
		for _, t := range times {
			if now.Sub(t) < time.Hour {
				recent = append(recent, t)
			}
		}
		if len(recent) == 0 {
			delete(h.seen, id)
		} else {
			h.seen[id] = recent
		}
	}
	if len(h.seen[sid]) >= PerSessionPerHour {
		return false
	}
	h.seen[sid] = append(h.seen[sid], now)
	return true
}
