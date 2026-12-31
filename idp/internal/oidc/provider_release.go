// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package oidc

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"log"
	"net/http"
	"time"
)

// A sign-in through a provider (Google, Microsoft, ...) runs in a window the
// sign-in frame opened, and completes only in that browser.
//
// The provider's answer does not complete it. It is held on the sign-in with
// a one-time secret, which the callback page gives to the window that opened
// it, and only to a page of this origin: the sign-in frame. The frame whose
// sign-in it is presents it here, and only then is the sign-in done and its
// code given out. A provider round done in another browser has no such
// window, and completes nothing.

// ReleasePath takes the secret of a provider's answer.
const ReleasePath = "/session/release"

// heldSignIn is a provider's answer waiting for its frame. Only the secret's
// hash is kept.
type heldSignIn struct {
	secret           [sha256.Size]byte
	userID, authCode string
	released         bool
}

// Hold keeps a provider's answer on a sign-in still open, and returns the
// secret that releases it. A later answer takes the place of an earlier one.
func (ss *SessionStore) Hold(sessionID, userID, authCode string) (secret string, ok bool) {
	b := make([]byte, 32)
	rand.Read(b)
	secret = base64.RawURLEncoding.EncodeToString(b)
	ss.mu.Lock()
	defer ss.mu.Unlock()
	s, found := ss.sessions[sessionID]
	if !found || s.Authenticated || time.Now().After(s.ExpiresAt) {
		return "", false
	}
	s.held = &heldSignIn{secret: sha256.Sum256([]byte(secret)), userID: userID, authCode: authCode}
	return secret, true
}

// Release completes a sign-in with the answer held on it. The same secret
// says yes again while the sign-in is kept, for a frame that lost the answer.
func (ss *SessionStore) Release(sessionID, secret string) bool {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	s, found := ss.sessions[sessionID]
	if !found || s.held == nil || time.Now().After(s.ExpiresAt) {
		return false
	}
	got := sha256.Sum256([]byte(secret))
	if subtle.ConstantTimeCompare(s.held.secret[:], got[:]) != 1 {
		return false
	}
	if s.Authenticated {
		return s.held.released
	}
	// The person signed in in this browser with their own provider account: a
	// notification to a holder's phones for this sign-in no longer stands, and
	// no wallet completed it, so it gives no browser handle.
	s.notify = nil
	s.inBrowser = true
	s.Authenticated, s.UserID, s.AuthCode = true, s.held.userID, s.held.authCode
	s.held.released = true
	return true
}

// byProvider says whether a provider's answer completed the sign-in.
func (ss *SessionStore) byProvider(sessionID string) bool {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	s, ok := ss.sessions[sessionID]
	return ok && s.inBrowser
}

// HandleRelease completes a provider sign-in for the frame that opened it.
//
//	POST /session/release {"session_id", "secret"}
//
// Every refusal reads the same.
func HandleRelease(ss *SessionStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		var body struct {
			SessionID string `json:"session_id"`
			Secret    string `json:"secret"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&body); err != nil ||
			!ss.Release(body.SessionID, body.Secret) {
			errorResponse(w, http.StatusNotFound, "invalid_request", "no provider sign-in to complete")
			return
		}
		log.Printf("session/release: provider sign-in completed client=%s", ss.clientOf(body.SessionID))
		w.WriteHeader(http.StatusNoContent)
	}
}
