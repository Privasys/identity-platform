// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package oidc

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/Privasys/idp/internal/f5/holders"
	"github.com/Privasys/idp/internal/f5/present"
	"github.com/Privasys/idp/internal/walletsession"
)

// F5 presentations (design f5-verifier-proofs, section 4).
//
// A sign-in that asks for attributes carries a presentation request: a DCQL
// query (OpenID4VP 1.0), privasys.id's own nonce for this sign-in, and the
// client id, which is the KB-JWT's aud. The wallet completes the sign-in with
// its passkey, saying in the same request that it will present (f5=1), then
// posts the presentation, or {"none": true}, on the wallet session that
// ceremony opened. Until then the sign-in's code yields no tokens.
//
// privasys.id accepts a presentation only from that session (the account and
// the passkey that completed this sign-in), checks it (package present), and
// registers its holder key to the account and app on first use: the KB-JWT,
// over this sign-in's nonce, is the proof of possession. The presentation
// goes to the app in the token response only (vp_token), and no copy is kept.

// CredentialQueryID is the one DCQL credential query's id.
const CredentialQueryID = "verified-attributes"

// f5Wait is how long a token request waits for a presentation that has not
// arrived yet. The wallet posts it right after its passkey assertion.
const f5Wait = 15 * time.Second

// f5State is where a sign-in's presentation stands.
type f5State int

const (
	f5Waiting   f5State = iota // the request was made; nothing arrived
	f5Checking                 // a presentation is being checked
	f5Presented                // accepted
	f5None                     // the wallet presents nothing
	f5Failed                   // refused: the sign-in yields no tokens
)

// F5Request is a sign-in's presentation request and what came of it.
type F5Request struct {
	Nonce     string
	Requested []string
	// Armed is set by the passkey ceremony that completed the sign-in when
	// the wallet said it will present; CredentialID is that passkey.
	Armed        bool
	CredentialID string
	State        f5State
	VP           json.RawMessage
	// Values are the presentation's disclosed claims, as strings (an object
	// such as address in its JSON form): what this sign-in verified.
	Values map[string]string
}

// F5 is the presentation path's configuration. Nil Config keeps it dormant:
// no sign-in carries a presentation request.
type F5 struct {
	Config  *present.Config
	Holders *holders.Store
}

var f5 *F5

// SetF5 turns the presentation path on (or off with nil). Called once at
// start, before the server answers.
func SetF5(c *F5) {
	if c != nil && c.Config == nil {
		c = nil
	}
	f5 = c
}

func newF5Request(requested []string) *F5Request {
	if f5 == nil {
		return nil
	}
	var names []string
	for _, k := range requested {
		if k != presenceAttribute {
			names = append(names, k)
		}
	}
	if len(names) == 0 {
		return nil
	}
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return nil
	}
	return &F5Request{Nonce: base64.RawURLEncoding.EncodeToString(b), Requested: names}
}

// presentationRequest is what the wallet reads (QR payload and
// /session/request).
func presentationRequest(s *AuthSession) map[string]any {
	if s.F5 == nil {
		return nil
	}
	claims := make([]map[string]any, 0, len(s.F5.Requested))
	for _, k := range s.F5.Requested {
		claims = append(claims, map[string]any{"path": []string{k}})
	}
	return map[string]any{
		"client_id": s.ClientID,
		"nonce":     s.F5.Nonce,
		"dcql_query": map[string]any{
			"credentials": []map[string]any{{
				"id":     CredentialQueryID,
				"format": present.TypCredential,
				"meta":   map[string]any{"vct_values": []string{present.VCT}},
				"claims": claims,
			}},
		},
	}
}

// ArmF5 marks that the wallet whose passkey credentialID completes the
// sign-in will present. It returns whether the sign-in has a presentation
// request (and so whether its code must wait).
func (ss *SessionStore) ArmF5(sessionID, credentialID string) bool {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	s, ok := ss.sessions[sessionID]
	if !ok || s.F5 == nil || s.F5.Armed || credentialID == "" {
		return false
	}
	s.F5.Armed, s.F5.CredentialID = true, credentialID
	return true
}

// f5Pending reports whether an armed sign-in is still waiting for its
// presentation.
func (s *AuthSession) f5Pending() bool {
	return s.F5 != nil && s.F5.Armed && (s.F5.State == f5Waiting || s.F5.State == f5Checking)
}

var errF5NotHere = errors.New("this sign-in takes no presentation from this session")

// claimF5 moves a waiting sign-in to checking, if this wallet session is
// the one its passkey ceremony opened. The nonce can then never be used
// again, whatever the check decides.
func (ss *SessionStore) claimF5(sessionID, userID, credentialID string) (client string, req F5Request, err error) {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	s, ok := ss.sessions[sessionID]
	if !ok || time.Now().After(s.ExpiresAt) {
		return "", F5Request{}, errF5NotHere
	}
	if s.F5 == nil || !s.F5.Armed || s.F5.State != f5Waiting || !s.Authenticated ||
		s.UserID != userID || s.F5.CredentialID != credentialID {
		return "", F5Request{}, errF5NotHere
	}
	s.F5.State = f5Checking
	return s.ClientID, *s.F5, nil
}

func (ss *SessionStore) finishF5(sessionID string, state f5State, vp json.RawMessage, values map[string]string) {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	if s, ok := ss.sessions[sessionID]; ok && s.F5 != nil && s.F5.State == f5Checking {
		s.F5.State, s.F5.VP, s.F5.Values = state, vp, values
	}
}

// takeF5 waits for an armed sign-in's presentation and hands it over once:
// the copy is dropped from the session. ok is false when no tokens may be
// issued (refused, never arrived, or the sign-in is gone).
func (ss *SessionStore) takeF5(ctx context.Context, sessionID string, wait time.Duration) (vp json.RawMessage, values map[string]string, ok bool) {
	deadline := time.Now().Add(wait)
	for {
		ss.mu.Lock()
		s, found := ss.sessions[sessionID]
		if !found || s.F5 == nil {
			ss.mu.Unlock()
			return nil, nil, false
		}
		switch s.F5.State {
		case f5Presented:
			vp, values = s.F5.VP, s.F5.Values
			s.F5.VP, s.F5.Values = nil, nil
			s.F5.State = f5None // delivered; a second redemption gets nothing
			ss.mu.Unlock()
			return vp, values, true
		case f5None:
			ss.mu.Unlock()
			return nil, nil, true
		case f5Failed:
			ss.mu.Unlock()
			return nil, nil, false
		}
		ss.mu.Unlock()
		if time.Now().After(deadline) {
			return nil, nil, false
		}
		select {
		case <-ctx.Done():
			return nil, nil, false
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// WalletSessionEntry resolves a wallet session bearer to the account and the
// passkey whose ceremony opened it.
type WalletSessionEntry func(token string) (userID, credentialID string, ok bool)

// DeviceTagOf names the phone a passkey lives on ("" if not known).
type DeviceTagOf func(userID, credentialID string) string

type presentationBody struct {
	SessionID string                     `json:"session_id"`
	VPToken   map[string]json.RawMessage `json:"vp_token"`
	None      bool                       `json:"none"`
	// Replaces is the thumbprint of this account's live key for this app
	// that the presented key takes over from (a refreshed or reissued
	// credential): it is deregistered and its index revoked.
	Replaces string `json:"replaces"`
}

// HandlePresentation is POST /session/presentation.
func HandlePresentation(ss *SessionStore, entry WalletSessionEntry, tagOf DeviceTagOf) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer wallet:")
		if !ok || tok == "" {
			errorResponse(w, http.StatusUnauthorized, "invalid_token", "a wallet session is required")
			return
		}
		userID, credID, ok := entry(tok)
		if !ok {
			errorResponse(w, http.StatusUnauthorized, "invalid_token", "a wallet session is required")
			return
		}
		raw, err := io.ReadAll(io.LimitReader(r.Body, present.MaxPresentation+4096))
		if err != nil || len(raw) > present.MaxPresentation+4000 {
			errorResponse(w, http.StatusBadRequest, "invalid_request", "the body is unreadable or too large")
			return
		}
		var body presentationBody
		if err := json.Unmarshal(raw, &body); err != nil || body.SessionID == "" {
			errorResponse(w, http.StatusBadRequest, "invalid_request", "session_id and vp_token or none are required")
			return
		}
		if body.None == (body.VPToken != nil) {
			errorResponse(w, http.StatusBadRequest, "invalid_request", "send vp_token or none, not both")
			return
		}
		client, req, err := ss.claimF5(body.SessionID, userID, credID)
		if err == nil && !walletsession.ForThisSignIn(r.Context(), client) {
			err = errF5NotHere
		}
		if err != nil {
			errorResponse(w, http.StatusForbidden, "access_denied", err.Error())
			return
		}
		if body.None {
			log.Printf("f5: the wallet presented nothing for client %s", client)
			ss.finishF5(body.SessionID, f5None, nil, nil)
			writePresentation(w, "none")
			return
		}
		vp, values, err := acceptPresentation(r.Context(), body, client, req, userID, tagOf(userID, credID))
		if err != nil {
			ss.finishF5(body.SessionID, f5Failed, nil, nil)
			log.Printf("f5: presentation refused for client %s: %v", client, err)
			errorResponse(w, http.StatusForbidden, "invalid_presentation", err.Error())
			return
		}
		// Claim names only: never a value.
		log.Printf("f5: presentation accepted for client %s (claims %s)", client, strings.Join(slices.Sorted(maps.Keys(values)), " "))
		ss.finishF5(body.SessionID, f5Presented, vp, values)
		writePresentation(w, "accepted")
	}
}

func writePresentation(w http.ResponseWriter, status string) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"status": status})
}

func acceptPresentation(ctx context.Context, body presentationBody, client string, req F5Request, userID, deviceTag string) (json.RawMessage, map[string]string, error) {
	c := f5
	if c == nil {
		return nil, nil, errors.New("presentations are not accepted")
	}
	if len(body.VPToken) != 1 {
		return nil, nil, errors.New("vp_token carries exactly one presentation")
	}
	list, ok := body.VPToken[CredentialQueryID]
	if !ok {
		return nil, nil, errors.New("vp_token answers another query")
	}
	// OpenID4VP 1.0: each query id maps to an array of presentations. This
	// query asks for one credential, so the array holds exactly one.
	var arr []json.RawMessage
	if err := json.Unmarshal(list, &arr); err != nil || len(arr) != 1 {
		return nil, nil, errors.New("vp_token.verified-attributes is an array of exactly one presentation")
	}
	raw := arr[0]
	if deviceTag == "" {
		return nil, nil, errors.New("the passkey of this sign-in names no device")
	}
	p, err := c.Config.Verify(raw, present.Expect{
		Aud: client, Nonce: req.Nonce, Requested: req.Requested, Now: time.Now(),
	})
	if err != nil {
		return nil, nil, err
	}
	// Read before the holder key is registered: a presentation whose claims
	// are not attribute claims registers nothing.
	values, err := claimStrings(p.Values)
	if err != nil {
		return nil, nil, err
	}
	jwk, err := json.Marshal(p.HolderJWK)
	if err != nil {
		return nil, nil, err
	}
	if _, err := c.Holders.Accept(holders.Key{
		Thumbprint: p.Thumbprint, UserID: userID, ClientID: client, JWK: string(jwk),
		DeviceTag: deviceTag,
	}, body.Replaces); err != nil {
		return nil, nil, err
	}
	return raw, values, nil
}

// f5Pending reports, under the store's lock, whether the sign-in is waiting
// for its wallet's presentation.
func (ss *SessionStore) f5Pending(sessionID string) bool {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	s, ok := ss.sessions[sessionID]
	return ok && s.f5Pending()
}

// HandleRemoveDeviceHolderKeys is DELETE /wallet/holder-keys/device: the
// wallet, having lost its credential store's key for good, deregisters every
// holder key its own device registered, for every app, before it registers
// any new one ("revoke before reissue"). The device is the one whose passkey
// opened the wallet session; nothing in the request names it. The keys are
// removed at once: their credentials are refused from then on, with no
// verifier involved. Answers:
//
//	200 {"removed": n}  done (n may be 0: nothing was registered)
//	401                  no wallet session
//	409 {"error": …}     the session's passkey names no device
//	500                  not recorded: try again
func HandleRemoveDeviceHolderKeys(store *holders.Store, entry WalletSessionEntry, tagOf DeviceTagOf) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer wallet:")
		if !ok || tok == "" {
			errorResponse(w, http.StatusUnauthorized, "invalid_token", "a wallet session is required")
			return
		}
		userID, credID, ok := entry(tok)
		if !ok {
			errorResponse(w, http.StatusUnauthorized, "invalid_token", "a wallet session is required")
			return
		}
		tag := tagOf(userID, credID)
		if tag == "" {
			errorResponse(w, http.StatusConflict, "no_device", "the passkey of this session names no device")
			return
		}
		n, err := store.RemoveDevice(userID, tag)
		if err != nil {
			log.Printf("f5: remove device holder keys: %v", err)
			errorResponse(w, http.StatusInternalServerError, "server_error", "the keys could not be removed; try again")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]int{"removed": n})
	}
}
