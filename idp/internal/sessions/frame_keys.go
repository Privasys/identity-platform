// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package sessions

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/Privasys/idp/internal/framekey"
	"github.com/Privasys/idp/internal/store"
	"github.com/Privasys/idp/internal/tokens"
)

// A session is one person at one client, in all their browsers. Each browser's
// sign-in frame holds a key of its own, recorded here, and a voucher is handed
// out only to one of them.

const (
	// maxFrameKeys bounds the browsers of one session; the least recently
	// used one goes first, and is recorded again at its next refresh.
	maxFrameKeys = 20
	frameKeyTTL  = 90 * 24 * time.Hour
)

func createFrameKeys(db *store.DB) error {
	_, err := db.Exec(`
		CREATE TABLE IF NOT EXISTS session_frame_keys (
			sid          TEXT NOT NULL,
			jkt          TEXT NOT NULL,          -- RFC 7638 thumbprint
			created_at   DATETIME NOT NULL,
			last_used_at DATETIME NOT NULL,
			PRIMARY KEY (sid, jkt)
		)`)
	if err != nil {
		return fmt.Errorf("create session_frame_keys: %w", err)
	}
	return nil
}

// RecordFrameKey records the key of one browser's frame for a session, or its
// use. The caller has checked that the request redeems that browser's own
// authorization code or refresh token: an access token alone never gets here.
func (s *Store) RecordFrameKey(sid, jkt string) error {
	if sid == "" || jkt == "" {
		return errors.New("frame key: sid and key required")
	}
	now := time.Now().UTC()
	if _, err := s.db.Exec(
		`INSERT INTO session_frame_keys (sid, jkt, created_at, last_used_at) VALUES (?, ?, ?, ?)
		 ON CONFLICT(sid, jkt) DO UPDATE SET last_used_at = excluded.last_used_at`,
		sid, jkt, now, now); err != nil {
		return err
	}
	_, err := s.db.Exec(
		`DELETE FROM session_frame_keys WHERE sid = ? AND jkt NOT IN (
			SELECT jkt FROM session_frame_keys WHERE sid = ? ORDER BY last_used_at DESC, rowid DESC LIMIT ?)`,
		sid, sid, maxFrameKeys)
	return err
}

// hasFrameKey reports whether the key is recorded for the session.
func (s *Store) hasFrameKey(sid, jkt string) (bool, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM session_frame_keys WHERE sid = ? AND jkt = ?`, sid, jkt).Scan(&n)
	return n > 0, err
}

func (s *Store) dropFrameKeys(sid string) error {
	_, err := s.db.Exec(`DELETE FROM session_frame_keys WHERE sid = ?`, sid)
	return err
}

// ownSession authenticates an access token of the session in the path: the
// token of another session of the same person, or a wallet's, is refused. It
// answers the request itself when it returns nil.
//
// A client with its own subjects has no platform token: its sign-in's own
// token is for the client, or for an app it stands for, and is accepted here.
// A token of the sign-in for any other app is not: that app is not given the
// approvals of the others.
func (s *Store) ownSession(w http.ResponseWriter, r *http.Request, issuer *tokens.Issuer) *Session {
	userID, tokenSID, err := s.authBearerFor(r, issuer, func(aud string) bool {
		if tokens.IsPlatformAudience(aud) {
			return true
		}
		sess, err := s.Get(r.PathValue("sid"))
		return err == nil && s.clientsOwnAudience(sess.ClientID, aud)
	})
	if err != nil {
		httpUnauth(w, err.Error())
		return nil
	}
	sid := r.PathValue("sid")
	if sid == "" || tokenSID != sid {
		httpErr(w, http.StatusForbidden, "the token is not of this session")
		return nil
	}
	sess, err := s.Get(sid)
	if err != nil || sess.UserID != userID {
		httpErr(w, http.StatusNotFound, "encauth not found")
		return nil
	}
	if sess.RevokedAt != nil || !time.Now().Before(sess.ExpiresAt) {
		httpErr(w, http.StatusGone, "session revoked")
		return nil
	}
	return sess
}

// clientsOwnAudience reports whether aud is what a client with its own
// subjects is issued tokens for: itself, or an attested app registered as its
// own.
func (s *Store) clientsOwnAudience(clientID, aud string) bool {
	if clientID == "" || s.sectorOf == nil || s.sectorOf(clientID) == "" {
		return false
	}
	if aud == clientID {
		return true
	}
	app, isApp := strings.CutPrefix(aud, "app:")
	return isApp && s.appsOf != nil && slices.Contains(s.appsOf(clientID), app)
}

// HandleUseEncAuth hands the sign-in frame a voucher for one use: with a
// statement that ties it to the SDK key the frame is about to send to the
// enclave.
//
//	POST /sessions/{sid}/encauth/use
//	Authorization: Bearer <an access token of this session>
//	DPoP: <proof by the frame's key, with ath and spk>
//	Body: {"host":"<app host>", "sdk_pub":"<base64url SEC1 P-256>", "origin":"<page origin>"}
//
// origin is the page the frame serves, pinned from its parent's first message.
// It must be one the session's client registered: otherwise 403, never a
// statement without it. An older frame that names none gets a statement
// without org.
func (s *Store) HandleUseEncAuth(issuer *tokens.Issuer, frames *framekey.Verifier) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sess := s.ownSession(w, r, issuer)
		if sess == nil {
			return
		}
		var req struct {
			Host   string `json:"host"`
			SDKPub string `json:"sdk_pub"`
			// V is the voucher version wanted: 1 (absent) for wire v2 with a
			// P-256 key, 2 for wire v3 with an X-Wing key.
			V uint8 `json:"v"`
			// Origin is the page the frame serves.
			Origin string `json:"origin"`
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, 8*1024))
		if err != nil || json.Unmarshal(body, &req) != nil || req.Host == "" {
			httpErr(w, http.StatusBadRequest, "host and sdk_pub required")
			return
		}
		sdkPub, err := base64.RawURLEncoding.DecodeString(req.SDKPub)
		if err != nil {
			httpErr(w, http.StatusBadRequest, "invalid sdk_pub")
			return
		}
		switch req.V {
		case 0, 1:
			if _, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), sdkPub); err != nil {
				httpErr(w, http.StatusBadRequest, "invalid sdk_pub")
				return
			}
		case 2:
			if len(sdkPub) != XWingPublicKeyLen {
				httpErr(w, http.StatusBadRequest, "invalid sdk_pub")
				return
			}
		default:
			httpErr(w, http.StatusBadRequest, "unknown voucher version")
			return
		}

		org := ""
		if req.Origin != "" {
			ok := false
			if s.originOf != nil {
				org, ok = s.originOf(sess.ClientID, req.Origin)
			}
			if !ok || org == "" {
				httpErr(w, http.StatusForbidden, "origin_not_registered")
				return
			}
		}

		if !frames.FromFrame(r) {
			httpErr(w, http.StatusForbidden, "only the sign-in frame may use a voucher")
			return
		}
		jkt, err := frames.Verify(r, framekey.Expect{
			AccessToken: strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "),
			SDKPub:      sdkPub,
		})
		if err != nil {
			if errors.Is(err, framekey.ErrNonce) {
				frames.SetNonce(w)
				httpErr(w, http.StatusUnauthorized, err.Error())
				return
			}
			httpErr(w, http.StatusUnauthorized, "invalid_dpop_proof")
			return
		}
		frames.SetNonce(w)
		known, err := s.hasFrameKey(sess.SID, jkt)
		if err != nil {
			httpErr(w, http.StatusInternalServerError, "frame key lookup failed")
			return
		}
		if !known {
			// The frame refreshes its sign-in, which records its key, and
			// asks again.
			httpErr(w, http.StatusForbidden, "frame_key_unknown")
			return
		}

		if req.V == 2 {
			env, err := s.GetEncAuthV2(sess.SID, req.Host)
			if err != nil {
				httpErr(w, http.StatusNotFound, "encauth not found")
				return
			}
			payload, err := base64.RawURLEncoding.DecodeString(env.Payload)
			if err != nil {
				httpErr(w, http.StatusInternalServerError, "stored voucher is malformed")
				return
			}
			bind, err := issuer.IssueEncAuthBind(sess.SID, payload, sdkPub, sess.ClientID, org)
			if err != nil {
				log.Printf("sessions/encauth: statement for client %s: %v", sess.ClientID, err)
				httpErr(w, http.StatusServiceUnavailable, "voucher use is not available")
				return
			}
			used := *env
			used.Bind = bind
			w.Header().Set("Cache-Control", "no-store")
			writeJSON(w, http.StatusOK, used)
			return
		}
		env, err := s.GetEncAuth(sess.SID, nil, req.Host)
		if err != nil {
			httpErr(w, http.StatusNotFound, "encauth not found")
			return
		}
		payload, err := base64.RawURLEncoding.DecodeString(env.Payload)
		if err != nil {
			httpErr(w, http.StatusInternalServerError, "stored voucher is malformed")
			return
		}
		bind, err := issuer.IssueEncAuthBind(sess.SID, payload, sdkPub, sess.ClientID, org)
		if err != nil {
			log.Printf("sessions/encauth: statement for client %s: %v", sess.ClientID, err)
			httpErr(w, http.StatusServiceUnavailable, "voucher use is not available")
			return
		}
		used := *env
		used.Bind = bind
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, http.StatusOK, used)
	}
}
