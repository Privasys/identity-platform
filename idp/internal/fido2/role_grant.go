// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

package fido2

// The Wallet card that completes a grant of an app's export role
// (internal/exportrole). The person who started the grant from the portal or
// the CLI approves it here, with their own passkey and its biometric:
//
//  1. pending: the wallet lists the grants waiting on this holder's card.
//  2. begin: a WebAuthn login with user verification REQUIRED, whose
//     challenge commits to this one grant: its id, the platform audience,
//     the app, the role, the grantee, the granter, the decision and the
//     expiry.
//  3. answer: the assertion is verified, and the grant is completed once
//     (exportrole.Store.Complete checks the granter's authority again).
//
// Unlike an app's approval card, nothing goes to an app: the answer is
// privasys.id's own.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/Privasys/idp/internal/accountfp"
	"github.com/Privasys/idp/internal/exportrole"
	"github.com/Privasys/idp/internal/push"
	"github.com/Privasys/idp/internal/store"
)

// roleGrantDomain separates this binding from every other digest a wallet
// credential signs.
const roleGrantDomain = "privasys-role-grant/v1"

// roleGrantDisplay is what the card shows; its digest is in the challenge,
// so what the holder read is what they signed. Version 1 names the grantee by
// the start of their raw id (grantee_short), which its holder chose; it stays
// for wallets that do not ask for version 2.
func roleGrantDisplay(appName, grantee, granteeShort string) [32]byte {
	return sha256.Sum256([]byte(roleGrantDomain + "/display\n" + appName + "\n" + grantee + "\n" + granteeShort + "\n" + roleGrantText))
}

// roleGrantDisplayV2 names the grantee by their fingerprint in this app's team
// (accountfp, all 48 characters), which nobody can choose. The card shows its
// first and last 8 characters, as the team lists do.
func roleGrantDisplayV2(appName, grantee, accountFP string) [32]byte {
	return sha256.Sum256([]byte(roleGrantDomain + "/display/v2\n" + appName + "\n" + grantee + "\n" + accountFP + "\n" + roleGrantText))
}

// roleGrantText is the card's sentence for the export role.
const roleGrantText = "can export this app's storage key, each time with their own passkey"

func roleGrantBinding(g *exportrole.Grant, display [32]byte, decision string, exp int64) [32]byte {
	return sha256.Sum256([]byte(fmt.Sprintf("%s\n%s\n%s\n%s\n%s\n%s\n%s\n%x\n%s\n%d",
		roleGrantDomain, g.ID, g.Audience, g.AppID, exportrole.Role(g.Audience, g.AppID, exportrole.ExporterTier),
		g.Grantee, g.Granter, display, decision, exp)))
}

// Notify tells the granter's wallet that a grant waits for its card. The push
// carries only its type and the grant id: the wallet reads the rest from
// /pending over TLS.
func (g *RoleGrants) Notify(gr *exportrole.Grant) {
	for _, t := range g.db.GetPushTokens(gr.Granter) {
		if err := push.Notify(context.Background(), g.db, gr.Granter, push.Message{
			Token:   t,
			Title:   "Approval needed",
			Body:    "Someone's access to an app's key waits for your approval",
			Data:    map[string]string{"type": "role-grant", "grant": gr.ID},
			Request: "role-grant:" + gr.ID,
			Expires: time.Unix(gr.ExpiresAt, 0),
		}); err != nil {
			log.Printf("fido2/role-grant: push: %v", err)
		}
	}
}

// refuse answers with a status and a short reason code the card shows.
func refuse(w http.ResponseWriter, status int, reason, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg, "reason": reason})
}

// RoleGrants serves the card's three routes.
type RoleGrants struct {
	h    *Handler
	db   *store.DB
	s    *exportrole.Store
	fp   *accountfp.Fingerprinter
	auth func(w http.ResponseWriter, r *http.Request) string

	mu      sync.Mutex
	pending map[string]*approvalPending // user ‖ 0 ‖ grant id
}

// NewRoleGrants wires the card. auth resolves the wallet session.
func (h *Handler) NewRoleGrants(db *store.DB, s *exportrole.Store, fp *accountfp.Fingerprinter, auth func(w http.ResponseWriter, r *http.Request) string) *RoleGrants {
	return &RoleGrants{h: h, db: db, s: s, fp: fp, auth: auth, pending: map[string]*approvalPending{}}
}

// HandlePending serves GET /wallet/role-grants/pending.
func (g *RoleGrants) HandlePending(w http.ResponseWriter, r *http.Request) {
	userID := g.auth(w, r)
	if userID == "" {
		return
	}
	list, err := g.s.PendingFor(userID)
	if err != nil {
		errorJSON(w, http.StatusInternalServerError, "could not list")
		return
	}
	out := []map[string]any{}
	for _, x := range list {
		fp := g.fp.Of(accountfp.AppTeam(x.Audience, x.AppID), x.Grantee)
		out = append(out, map[string]any{
			"id":           x.ID,
			"user_id":      userID, // the identity whose passkey answers
			"app_id":       x.AppID,
			"app_name":     x.AppName,
			"grantee":      x.Grantee, // account ids, as in the challenge
			"grantee_name": exportrole.DisplayName(g.db, x.Grantee, accountfp.Short(fp)),
			// Version 1 cards only: the start of the raw id, which its holder chose.
			"grantee_short": legacyShort(x.Grantee),
			// What a version 2 card shows (its first and last 8 characters) and signs.
			"account_fp": fp,
			// Another member of the team could pass for the grantee: caution only.
			"lookalike":  g.s.Lookalike(g.fp, x.Audience, x.AppID, x.Grantee),
			"granter":    x.Granter,
			"role":       "export",
			"text":       roleGrantText,
			"expires_at": x.ExpiresAt,
		})
	}
	writeJSON(w, map[string]any{"grants": out})
}

// HandleBegin serves POST /wallet/role-grants/{id}/begin {decision}.
func (g *RoleGrants) HandleBegin(w http.ResponseWriter, r *http.Request) {
	userID := g.auth(w, r)
	if userID == "" {
		return
	}
	var body struct {
		Decision string `json:"decision"`
		// Display is the card's version: "v2" signs the grantee's fingerprint,
		// anything else version 1 (wallets that predate it).
		Display string `json:"display"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<10)).Decode(&body) != nil ||
		(body.Decision != "approve" && body.Decision != "decline") {
		errorJSON(w, http.StatusBadRequest, "decision is approve or decline")
		return
	}
	id := r.PathValue("id")
	grant, err := g.s.Get(id, userID)
	switch {
	case err != nil:
		refuse(w, http.StatusNotFound, "not_found", "no such grant")
		return
	case grant.Status == "expired":
		refuse(w, http.StatusGone, "expired", "the grant has expired")
		return
	case grant.Status != "pending":
		refuse(w, http.StatusConflict, "answered", "the grant was already answered")
		return
	}
	accountFP := g.fp.Of(accountfp.AppTeam(grant.Audience, grant.AppID), grant.Grantee)
	granteeName := exportrole.DisplayName(g.db, grant.Grantee, accountfp.Short(accountFP))
	granteeShort := legacyShort(grant.Grantee)
	display, displayVersion := roleGrantDisplay(grant.AppName, granteeName, granteeShort), "v1"
	if body.Display == "v2" {
		display, displayVersion = roleGrantDisplayV2(grant.AppName, granteeName, accountFP), "v2"
	}
	creds, err := g.h.loadCredentials(userID)
	if err != nil || len(creds) == 0 {
		errorJSON(w, http.StatusConflict, "no passkey for this identity")
		return
	}
	user := &idpUser{ID: []byte(userID), Name: userID, Credentials: creds}
	options, session, err := g.h.webAuthn.BeginLogin(user, webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		log.Printf("fido2/role-grant: begin login: %v", err)
		errorJSON(w, http.StatusInternalServerError, "could not begin")
		return
	}
	exp := time.Now().Add(approvalWindow)
	if until := time.Unix(grant.ExpiresAt, 0); until.Before(exp) {
		exp = until
	}
	binding := roleGrantBinding(grant, display, body.Decision, exp.Unix())
	options.Response.Challenge = protocol.URLEncodedBase64(binding[:])
	session.Challenge = base64.RawURLEncoding.EncodeToString(binding[:])

	g.mu.Lock()
	for k, p := range g.pending {
		if time.Now().After(p.expiresAt) {
			delete(g.pending, k)
		}
	}
	g.pending[pendingKey(userID, id)] = &approvalPending{session: session, user: user, decision: body.Decision, expiresAt: exp}
	g.mu.Unlock()

	writeJSON(w, map[string]any{
		"options":        options,
		"grant":          grant.ID,
		"user_id":        userID,
		"audience":       grant.Audience,
		"app_id":         grant.AppID,
		"app_name":       grant.AppName,
		"role":           exportrole.Role(grant.Audience, grant.AppID, exportrole.ExporterTier),
		"grantee":        grant.Grantee,
		"grantee_name":   granteeName,
		"grantee_short":  granteeShort,
		"account_fp":     accountFP,
		"display":        displayVersion,
		"granter":        grant.Granter,
		"text":           roleGrantText,
		"display_digest": fmt.Sprintf("%x", display),
		"decision":       body.Decision,
		"expires_at":     exp.Unix(),
	})
}

// HandleAnswer serves POST /wallet/role-grants/{id}/answer {decision, assertion}.
func (g *RoleGrants) HandleAnswer(w http.ResponseWriter, r *http.Request) {
	userID := g.auth(w, r)
	if userID == "" {
		return
	}
	var body struct {
		Decision  string          `json:"decision"`
		Assertion json.RawMessage `json:"assertion"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&body) != nil || body.Decision == "" || len(body.Assertion) == 0 {
		errorJSON(w, http.StatusBadRequest, "decision and assertion are required")
		return
	}
	id := r.PathValue("id")
	key := pendingKey(userID, id)
	g.mu.Lock()
	p := g.pending[key]
	delete(g.pending, key) // one try per begin
	g.mu.Unlock()
	if p == nil || time.Now().After(p.expiresAt) || p.decision != body.Decision {
		errorJSON(w, http.StatusBadRequest, "begin again: this answer was not started, or has lapsed")
		return
	}
	parsed, err := protocol.ParseCredentialRequestResponseBody(bytes.NewReader(body.Assertion))
	if err != nil {
		errorJSON(w, http.StatusBadRequest, "invalid assertion")
		return
	}
	if !parsed.Response.AuthenticatorData.Flags.UserVerified() {
		errorJSON(w, http.StatusUnauthorized, "the passkey was used without the biometric")
		return
	}
	if _, err := g.h.webAuthn.ValidateLogin(p.user, *p.session, parsed); err != nil {
		log.Printf("fido2/role-grant: assertion refused: %v", err)
		errorJSON(w, http.StatusUnauthorized, "the passkey signature did not verify")
		return
	}
	grant, err := g.s.Complete(id, userID, body.Decision)
	switch {
	case err == nil:
	case errors.Is(err, exportrole.ErrForbidden):
		refuse(w, http.StatusForbidden, "authority_lost", "you no longer hold the right to grant this role")
		return
	case errors.Is(err, exportrole.ErrNotFound):
		refuse(w, http.StatusNotFound, "not_found", "no such grant")
		return
	case errors.Is(err, exportrole.ErrExpired):
		refuse(w, http.StatusGone, "expired", "the grant has expired")
		return
	case errors.Is(err, exportrole.ErrAnswered):
		refuse(w, http.StatusConflict, "answered", "the grant was already answered")
		return
	case errors.Is(err, exportrole.ErrConflict), errors.Is(err, exportrole.ErrBadRequest):
		refuse(w, http.StatusConflict, "not_on_team", "the person is no longer on this app's team")
		return
	default:
		log.Printf("fido2/role-grant: complete: %v", err)
		errorJSON(w, http.StatusInternalServerError, "could not complete")
		return
	}
	log.Printf("fido2/role-grant: grant %s %s (app %s)", grant.ID, grant.Status, grant.AppID)
	writeJSON(w, map[string]any{"grant": grant.ID, "status": grant.Status, "app_id": grant.AppID})
}

// legacyShort is version 1's grantee_short: the first 8 characters of the raw
// id. Only version 1 cards use it; nothing else shows part of a raw id.
func legacyShort(userID string) string {
	if len(userID) > 8 {
		return userID[:8]
	}
	return userID
}
