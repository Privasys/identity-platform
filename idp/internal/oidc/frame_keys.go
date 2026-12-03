// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package oidc

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"time"

	"github.com/Privasys/idp/internal/framekey"
	"github.com/Privasys/idp/internal/sessions"
	"github.com/Privasys/idp/internal/store"
)

// FrameKeyMode says what the token endpoint enforces. It never changes what
// is stored, so going back one step signs nobody out.
type FrameKeyMode string

const (
	// FrameKeysOff ignores proofs.
	FrameKeysOff FrameKeyMode = "off"
	// FrameKeysRecord records the key of a frame that proves one. A refresh
	// token works without a proof, as before.
	FrameKeysRecord FrameKeyMode = "record"
	// FrameKeysTie also refuses a refresh token whose sign-in has a key when
	// the request does not prove that key.
	FrameKeysTie FrameKeyMode = "tie"
)

// FrameKeys is the token endpoint's part in knowing a browser's sign-in frame
// by its key. Nil is FrameKeysOff.
type FrameKeys struct {
	Verifier *framekey.Verifier
	Mode     FrameKeyMode
	// LegacyUntil ends the exception for refresh tokens from before frame
	// keys existed: they do not say whose sign-in they are, and may add a key
	// until then.
	LegacyUntil time.Time
}

// NewFrameKeys checks the settings. An empty mode is off, and legacyUntil is
// a date (2006-01-02) or empty for no exception.
func NewFrameKeys(v *framekey.Verifier, mode, legacyUntil string) (*FrameKeys, error) {
	f := &FrameKeys{Verifier: v, Mode: FrameKeyMode(mode)}
	switch f.Mode {
	case "":
		f.Mode = FrameKeysOff
	case FrameKeysOff, FrameKeysRecord, FrameKeysTie:
	default:
		return nil, fmt.Errorf("frame keys: unknown mode %q", mode)
	}
	if legacyUntil != "" {
		t, err := time.Parse(time.DateOnly, legacyUntil)
		if err != nil {
			return nil, fmt.Errorf("frame keys: the end of the exception: %w", err)
		}
		f.LegacyUntil = t
	}
	return f, nil
}

func (f *FrameKeys) on() bool { return f != nil && f.Mode != FrameKeysOff }

// proven returns the key the request proves, "" without a proof. A bad proof
// is answered here, with ok=false, and the caller has spent nothing yet.
func (f *FrameKeys) proven(w http.ResponseWriter, r *http.Request) (jkt string, ok bool) {
	if !f.on() {
		return "", true
	}
	jkt, err := f.Verifier.Verify(r, framekey.Expect{})
	switch {
	case errors.Is(err, framekey.ErrNoProof):
		return "", true
	case errors.Is(err, framekey.ErrNonce):
		f.Verifier.SetNonce(w)
		errorResponse(w, http.StatusBadRequest, "use_dpop_nonce", "Send the proof again with the nonce of this answer")
		return "", false
	case err != nil:
		errorResponse(w, http.StatusBadRequest, "invalid_dpop_proof", err.Error())
		return "", false
	}
	f.Verifier.SetNonce(w)
	if !f.Verifier.FromFrame(r) {
		return "", true // a key, but not the frame's
	}
	return jkt, true
}

// keyForCode is the key a code's sign-in gets: only one that the frame's own
// flow was given.
func (f *FrameKeys) keyForCode(ac *AuthCode, jkt string) string {
	if !f.on() || !ac.FromFrame {
		return ""
	}
	return jkt
}

// keyForRefresh is the key of the rotated refresh token, and whether the
// request may go on. A sign-in's key never changes.
func (f *FrameKeys) keyForRefresh(rt *store.RefreshToken, jkt string) (next string, ok bool) {
	if rt.FrameKey != "" {
		return rt.FrameKey, f == nil || f.Mode != FrameKeysTie || jkt == rt.FrameKey
	}
	if !f.on() || jkt == "" {
		return "", true
	}
	mayAdd := rt.Origin == store.OriginFrame ||
		rt.Origin == store.OriginUnknown && time.Now().Before(f.LegacyUntil)
	if !mayAdd {
		return "", true
	}
	return jkt, true
}

// refuseFrameKey answers a refresh without the sign-in's key. The refresh
// token is not spent, and the reason tells the frame so: one that could not
// read its key this time asks again instead of ending the sign-in.
func refuseFrameKey(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusBadRequest)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"error":             "invalid_grant",
		"error_description": "This sign-in belongs to the browser that made it",
		"reason":            "frame_key",
	})
}

// record notes the key on the session, and returns it, or "" when that failed:
// a refresh token is never tied to a key the session does not know.
func (f *FrameKeys) record(sess *sessions.Store, sid, jkt string) string {
	if jkt == "" || sess == nil || sid == "" {
		return ""
	}
	if err := sess.RecordFrameKey(sid, jkt); err != nil {
		log.Printf("token: record frame key: %v", err)
		return ""
	}
	return jkt
}

// frameFlow reports whether an /authorize request starts the frame's own
// flow: no redirect, the page it is in named, and made by a page of this
// origin. A program that is no browser can claim as much, and still needs the
// person to approve its sign-in.
func frameFlow(r *http.Request, redirectURI, issuerURL string) bool {
	return redirectURI == "" && r.URL.Query().Get("parent_origin") != "" && framekey.SameOrigin(r, issuerURL)
}
