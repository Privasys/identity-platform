// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package oidc

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/Privasys/idp/internal/caller"
	"github.com/Privasys/idp/internal/framekey"
)

// A browser handle (plans/signin-push-first-visit.md).
//
// The sign-in frame has a separate storage on every site, so on a site this
// browser has not signed in to it knows no reach handle. What it can read
// there, through a popup of privasys.id's own origin opened by the person's
// click, is privasys.id's unpartitioned list. A browser handle is that list's
// entry: it names an identity and nothing else, and rings every phone of it
// for a sign-in of any site.
//
// It replaces a phone's raw push token, which anyone who holds it can push
// any text to through the relay. A browser handle rings only a real pending
// sign-in, with privasys.id's own sealed text, and only the identity it names
// completes that sign-in (MayComplete).
//
// It is given to the frame that signed in, and to nobody else: the request
// carries a proof by the key that frame proved when it redeemed the sign-in's
// code. The key is not extractable and lives in the frame's storage, so the
// page that embeds the frame cannot ask, and neither can the relay, which
// sees the wallet's answer in the clear. Nothing here logs a handle.

const (
	// replacesMax is how many values one replaces call may name.
	replacesMax = 16
	// replacesPerHandle in notifyHandleWindow.
	replacesPerHandle = 6
)

// noteFrameKey records, at the code exchange, the key the sign-in's frame
// proved. An empty id or key records nothing.
func (ss *SessionStore) noteFrameKey(id, jkt string) {
	if id == "" || jkt == "" {
		return
	}
	ss.mu.Lock()
	defer ss.mu.Unlock()
	if s, ok := ss.sessions[id]; ok && s.Authenticated {
		s.frameKey = jkt
	}
}

// browserMintable says for which identity the frame that proved jkt may get
// a browser handle for sign-in id, and marks it given: once per sign-in. All
// of these hold, or it is refused:
//   - the sign-in is one of the frame's own flow, completed, and still kept
//     (a sign-in is kept for five minutes from its start);
//   - it is not a device request;
//   - a wallet completed it: the wallet took the sign-in's site handle, and
//     the person did not complete it in the browser with a provider account;
//   - jkt is the key recorded for it at its code exchange. With no key
//     recorded there is no handle.
func (ss *SessionStore) browserMintable(id, jkt string) (userID string, ok bool) {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	s, found := ss.sessions[id]
	if !found || jkt == "" || !s.Authenticated || s.UserID == "" || !s.FromFrame || s.Facts.Device || s.Facts.Page == "" ||
		!s.handleMinted || s.inBrowser || s.frameKey == "" || s.frameKey != jkt || s.browserMinted {
		return "", false
	}
	s.browserMinted = true
	return s.UserID, true
}

// frameProof is the key the request proves, as the token endpoint reads it:
// from a page of this origin, bound to this method and path, with a current
// nonce. ok is false when the answer was written.
func frameProof(w http.ResponseWriter, r *http.Request, frames *framekey.Verifier) (jkt string, ok bool) {
	if frames == nil || !frames.FromFrame(r) {
		errorResponse(w, http.StatusNotFound, "invalid_request", "no sign-in of yours to remember")
		return "", false
	}
	jkt, err := frames.Verify(r, framekey.Expect{})
	switch {
	case errors.Is(err, framekey.ErrNonce):
		frames.SetNonce(w)
		errorResponse(w, http.StatusBadRequest, "use_dpop_nonce", "Send the proof again with the nonce of this answer")
		return "", false
	case err != nil:
		errorResponse(w, http.StatusNotFound, "invalid_request", "no sign-in of yours to remember")
		return "", false
	}
	return jkt, true
}

// HandleBrowserHandle gives the frame of a sign-in a wallet has just
// completed a browser handle for that identity.
//
//	POST /session/browser-handle {"session_id"}   DPoP: <proof by the frame's key>
//
// Every refusal reads the same.
func HandleBrowserHandle(ss *SessionStore, reach ReachStore, frames *framekey.Verifier) http.HandlerFunc {
	perIP := newCallerLimit(notifyPerIPMinute)
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if !perIP.allow(caller.Address(r)) {
			errorResponse(w, http.StatusNotFound, "invalid_request", "no sign-in of yours to remember")
			return
		}
		jkt, ok := frameProof(w, r, frames)
		if !ok {
			return
		}
		var body struct {
			SessionID string `json:"session_id"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&body); err != nil || body.SessionID == "" {
			errorResponse(w, http.StatusBadRequest, "invalid_request", "session_id is required")
			return
		}
		userID, ok := ss.browserMintable(body.SessionID, jkt)
		if !ok {
			errorResponse(w, http.StatusNotFound, "invalid_request", "no sign-in of yours to remember")
			return
		}
		handle, err := reach.MintBrowserHandle(userID)
		if err != nil {
			errorResponse(w, http.StatusInternalServerError, "server_error", "could not make a handle")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"handle": handle})
	}
}

// HandleBrowserHandleReplaces says which of the values a browser already
// holds belong to the identity of a browser handle it holds: the other
// browser handles, which are then forgotten, and the phone tokens. The
// browser drops those: one entry per account. Holding the handle is the
// authority, and the answer names only values the caller sent.
//
//	POST /session/browser-handle/replaces {"handle", "handles": [...], "tokens": [...]}
func HandleBrowserHandleReplaces(reach ReachStore) http.HandlerFunc {
	perIP := newCallerLimit(notifyPerIPMinute)
	perHandle := newWindowLimit(replacesPerHandle, notifyHandleWindow)
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		var body struct {
			Handle  string   `json:"handle"`
			Handles []string `json:"handles"`
			Tokens  []string `json:"tokens"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, notifyMaxBodyBytes)).Decode(&body); err != nil ||
			body.Handle == "" || len(body.Handle) > 64 || len(body.Handles)+len(body.Tokens) > replacesMax {
			errorResponse(w, http.StatusBadRequest, "invalid_request", "a handle and at most 16 values are required")
			return
		}
		out := struct {
			Handles []string `json:"handles"`
			Tokens  []string `json:"tokens"`
		}{Handles: []string{}, Tokens: []string{}}
		if perIP.allow(caller.Address(r)) && perHandle.allow(handleKey(body.Handle)) {
			if userID, ok := reach.ResolveBrowserHandle(body.Handle); ok {
				others := body.Handles[:0:0]
				for _, h := range body.Handles {
					// Never the handle that asks.
					if h != body.Handle {
						others = append(others, h)
					}
				}
				if hs, ts := reach.ReplacedBy(userID, others, body.Tokens); len(hs)+len(ts) > 0 {
					out.Handles, out.Tokens = append(out.Handles, hs...), append(out.Tokens, ts...)
				}
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(out)
	}
}

// HandleForgetBrowserHandle deletes a browser handle; holding it is the
// authority.
//
//	POST /session/browser-handle/forget {"handle"}
func HandleForgetBrowserHandle(reach ReachStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Handle string `json:"handle"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&body); err == nil && body.Handle != "" && len(body.Handle) <= 64 {
			reach.ForgetBrowserHandle(body.Handle)
		}
		w.WriteHeader(http.StatusNoContent)
	}
}
