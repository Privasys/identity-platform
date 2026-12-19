// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package oidc

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Privasys/idp/internal/caller"
	"github.com/Privasys/idp/internal/clients"
	"github.com/Privasys/idp/internal/walletsession"
)

// A sign-in by notification (plans/signin-push-every-phone.md).
//
// The browser keeps a reach handle in place of a phone's push token. It names
// one identity and one site's origin. The frame asks privasys.id to notify
// (POST /session/notify); privasys.id sends to every phone of that identity,
// sealed per phone, only when the handle's origin is the origin the sign-in
// recorded at /authorize. The push carries a sealed reference only: the phone
// fetches the request (GET /session/request) with a proof made by its
// push-bind key, which privasys.id accepts only from a phone registered to the
// identity it notified. Only that identity completes the sign-in: anyone
// else ends it, and no other path completes it.
//
// What privasys.id learns here (that an identity is asked to sign in at a
// site) lives only on the pending sign-in, and goes with it at its answer or
// expiry. Nothing here logs a handle, an identity or an origin.

// SignInRinger sends the sign-in notification for ref to every phone of
// userID. Set from main.go; nil turns notification sign-ins off.
type SignInRinger func(userID, ref string, exp time.Time)

// ReachStore is what the handlers need of the database.
type ReachStore interface {
	MintReachHandle(userID, clientID, origin string) (string, error)
	ResolveReachHandle(handle string) (userID, clientID, origin string, ok bool)
	ForgetReachHandle(handle string)
	ForgetReachHandles(userID string)
	// A browser handle names an identity only (browser_handle.go).
	MintBrowserHandle(userID string) (string, error)
	ResolveBrowserHandle(handle string) (userID string, ok bool)
	ForgetBrowserHandle(handle string)
	ReplacedBy(userID string, handles, tokens []string) (sameHandles, sameTokens []string)
	// PushBinding is the key a phone's registration of token for userID came
	// with, and whether that registration is bound to it.
	PushBinding(userID, token string) (bindPub string, bound bool)
}

const (
	// notifyResendAfter is how long the frame waits before it may ring again.
	notifyResendAfter = 20 * time.Second
	// notifyMaxRings per sign-in: the first, and one resend.
	notifyMaxRings = 2
	// notifyPerHandle in notifyHandleWindow.
	notifyPerHandle    = 10
	notifyHandleWindow = 10 * time.Minute
	// notifyPerBrowserHandle in the same window: a browser handle rings for
	// any site, and a sign-in at a site with no registered client costs its
	// caller nothing, so it gets fewer.
	notifyPerBrowserHandle = 4
	// notifyPerIPMinute is per caller address and minute.
	notifyPerIPMinute = 30
	// requestProofWindow bounds |now - issued_at| of a request proof.
	requestProofWindow = 5 * time.Minute
	// maxRelayFields and their sizes: what the frame tells the wallet about
	// the relay it waits on, served to the notified phone and never pushed.
	maxRelayFields     = 24
	maxRelayKey        = 32
	maxRelayValue      = 1024
	maxRelayTotal      = 4096
	notifyMaxBodyBytes = 8 << 10
)

var relayKey = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]{0,31}$`)

// notifyState is a sign-in's notification: kept on the pending sign-in only.
type notifyState struct {
	userID   string
	relay    map[string]string
	rings    int
	lastRing time.Time
}

// reached is what a handle resolved to: an identity, and for a site handle
// its client and origin. browser is the stored kind of the row, never a
// caller's prefix. The zero value is a handle that did not resolve.
type reached struct {
	userID, clientID, origin string
	browser                  bool
}

// ring is a notify call for sign-in id by a handle that resolved to to. It
// says whether to notify now: only for a pending sign-in, by its first
// identity, within the ring limits; and for a site handle, only of the
// handle's client and origin. A browser handle rings a sign-in of any site.
func (ss *SessionStore) ring(id string, to reached, relay map[string]string, now time.Time) (exp time.Time, send bool) {
	userID := to.userID
	ss.mu.Lock()
	defer ss.mu.Unlock()
	s, ok := ss.sessions[id]
	if !ok || now.After(s.ExpiresAt) || userID == "" || s.Authenticated || s.Facts.Device || s.Facts.Page == "" {
		return time.Time{}, false
	}
	if !to.browser && (s.ClientID != to.clientID || s.Facts.Page != to.origin) {
		return time.Time{}, false
	}
	if s.notify == nil {
		s.notify = &notifyState{userID: userID, relay: relay}
	}
	n := s.notify
	if n.userID != userID {
		// Another identity's handle: it rings nothing.
		return time.Time{}, false
	}
	if n.rings >= notifyMaxRings || (n.rings > 0 && now.Sub(n.lastRing) < notifyResendAfter) {
		return time.Time{}, false
	}
	n.rings++
	n.lastRing = now
	return s.ExpiresAt, true
}

// notified is the identity a pending sign-in notified and its relay fields;
// ok is false when nobody was notified.
func (ss *SessionStore) notified(id string) (userID string, relay map[string]string, ok bool) {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	s, found := ss.sessions[id]
	if !found || s.notify == nil {
		return "", nil, false
	}
	return s.notify.userID, s.notify.relay, true
}

// MayComplete is the check before a wallet's sign-in issues anything. A
// sign-in nobody was notified for passes. A notified one passes only for the
// identity it notified; another identity ends it, as a decline does. On a
// pass, the notification is dropped and the sign-in completes as before.
func (ss *SessionStore) MayComplete(id, userID string) error {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	s, ok := ss.sessions[id]
	if !ok || s.notify == nil {
		return nil
	}
	if s.notify.userID != userID {
		delete(ss.sessions, id)
		return errNotNotified
	}
	s.notify = nil
	return nil
}

var errNotNotified = fmt.Errorf("this sign-in was sent to another identity: it is over")

// mintable says whether userID may get a handle for a sign-in it completed,
// and for which client and origin; a sign-in gives one handle.
func (ss *SessionStore) mintable(id, userID string) (clientID, origin string, ok bool) {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	s, found := ss.sessions[id]
	if !found || !s.Authenticated || s.UserID != userID || s.Facts.Device || s.Facts.Page == "" || s.handleMinted {
		return "", "", false
	}
	s.handleMinted = true
	return s.ClientID, s.Facts.Page, true
}

// clientOf is the client of a sign-in, "" for an unknown one.
func (ss *SessionStore) clientOf(id string) string {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	if s, ok := ss.sessions[id]; ok {
		return s.ClientID
	}
	return ""
}

// DropNotify ends a sign-in's notification: only for a path
// where the person completes it in this browser themselves (a social
// provider), never for one a phone answers.
func (ss *SessionStore) DropNotify(id string) {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	if s, ok := ss.sessions[id]; ok {
		s.notify = nil
		// No wallet completed it: it gives no browser handle.
		s.inBrowser = true
	}
}

// windowLimit counts per key within a fixed window.
type windowLimit struct {
	max    int
	window time.Duration
	mu     sync.Mutex
	start  time.Time
	seen   map[string]int
	now    func() time.Time
}

func newWindowLimit(max int, window time.Duration) *windowLimit {
	return &windowLimit{max: max, window: window, seen: map[string]int{}, now: time.Now}
}

func (l *windowLimit) allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if now := l.now(); now.Sub(l.start) >= l.window {
		l.start, l.seen = now, map[string]int{}
	}
	l.seen[key]++
	return l.seen[key] <= l.max
}

// validRelay checks the relay fields a frame sends.
func validRelay(m map[string]string) bool {
	if len(m) > maxRelayFields {
		return false
	}
	total := 0
	for k, v := range m {
		if !relayKey.MatchString(k) || len(v) > maxRelayValue {
			return false
		}
		total += len(k) + len(v)
	}
	return total <= maxRelayTotal
}

// HandleNotify asks privasys.id to notify the holder's phones for a sign-in.
//
//	POST /session/notify {"session_id", "handle", "relay": {...}}
//
// The answer is always {"ok": true}: the same for an unknown handle, a
// sign-in it may not ring, no phone, or a limit, so it tells nothing about a
// handle or a holder.
func HandleNotify(ss *SessionStore, reach ReachStore, ringer SignInRinger) http.HandlerFunc {
	perIP := newCallerLimit(notifyPerIPMinute)
	perHandle := newWindowLimit(notifyPerHandle, notifyHandleWindow)
	perBrowserHandle := newWindowLimit(notifyPerBrowserHandle, notifyHandleWindow)
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		var body struct {
			SessionID string            `json:"session_id"`
			Handle    string            `json:"handle"`
			Relay     map[string]string `json:"relay"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, notifyMaxBodyBytes)).Decode(&body); err != nil ||
			body.SessionID == "" || body.Handle == "" || len(body.Handle) > 64 || !validRelay(body.Relay) {
			errorResponse(w, http.StatusBadRequest, "invalid_request", "session_id, handle and relay are required")
			return
		}
		var to reached
		if ringer != nil && perIP.allow(caller.Address(r)) && perHandle.allow(handleKey(body.Handle)) {
			// A site with no registered client is limited per site too.
			if u, c, o, ok := reach.ResolveReachHandle(body.Handle); ok {
				if !clients.IsOriginClientID(c) || originNotifies.allow(c) {
					to = reached{userID: u, clientID: c, origin: o}
				}
			} else if u, ok := reach.ResolveBrowserHandle(body.Handle); ok && perBrowserHandle.allow(handleKey(body.Handle)) {
				// The kind is the row's. The site is the sign-in's own.
				if c := ss.clientOf(body.SessionID); !clients.IsOriginClientID(c) || originNotifies.allow(c) {
					to = reached{userID: u, browser: true}
				}
			}
		}
		exp, send := ss.ring(body.SessionID, to, body.Relay, time.Now())
		if send {
			go ringer(to.userID, body.SessionID, exp)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
	}
}

// handleKey is the limit counter's key for a handle: its hash, never the handle.
func handleKey(handle string) string {
	h := sha256.Sum256([]byte(handle))
	return hex.EncodeToString(h[:])
}

// requestProofText is what a phone signs with its push-bind key to read a
// sign-in it was notified of.
func requestProofText(token, ref string, issuedAt int64) []byte {
	return []byte("privasys-signin-request/v1\n" + token + "\n" + ref + "\n" + strconv.FormatInt(issuedAt, 10))
}

// provenTarget says whether r carries a proof, by a phone registered (and
// bound) to userID, for reading ref:
//
//	X-Privasys-Push-Token: <expo token>
//	X-Privasys-Push-Proof: <issued_at>.<base64url ed25519 signature>
func provenTarget(r *http.Request, reach ReachStore, userID, ref string, now time.Time) bool {
	token := r.Header.Get("X-Privasys-Push-Token")
	at, sigB64, ok := strings.Cut(r.Header.Get("X-Privasys-Push-Proof"), ".")
	if token == "" || len(token) > 256 || !ok {
		return false
	}
	issuedAt, err := strconv.ParseInt(at, 10, 64)
	if err != nil {
		return false
	}
	if d := now.Sub(time.Unix(issuedAt, 0)); d < -requestProofWindow || d > requestProofWindow {
		return false
	}
	bindPub, bound := reach.PushBinding(userID, token)
	if !bound {
		return false
	}
	pub, err := base64.RawURLEncoding.DecodeString(bindPub)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return false
	}
	sig, err := base64.RawURLEncoding.DecodeString(sigB64)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return false
	}
	return ed25519.Verify(ed25519.PublicKey(pub), requestProofText(token, ref, issuedAt), sig)
}

// HandleReachHandle gives the wallet a handle for the browser of a sign-in it
// has just completed, bound to that identity and that sign-in's origin.
//
//	POST /wallet/reach-handle {"session_id"}   Authorization: Bearer wallet:<token>
func HandleReachHandle(ss *SessionStore, reach ReachStore, entry WalletSessionEntry) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer wallet:")
		if !ok || tok == "" {
			errorResponse(w, http.StatusUnauthorized, "invalid_token", "a wallet session is required")
			return
		}
		userID, _, ok := entry(tok)
		if !ok {
			errorResponse(w, http.StatusUnauthorized, "invalid_token", "a wallet session is required")
			return
		}
		var body struct {
			SessionID string `json:"session_id"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&body); err != nil || body.SessionID == "" {
			errorResponse(w, http.StatusBadRequest, "invalid_request", "session_id is required")
			return
		}
		clientID, origin, ok := ss.mintable(body.SessionID, userID)
		if ok && !walletsession.ForThisSignIn(r.Context(), clientID) {
			ok = false
		}
		if !ok {
			errorResponse(w, http.StatusNotFound, "invalid_request", "no sign-in of yours to remember")
			return
		}
		handle, err := reach.MintReachHandle(userID, clientID, origin)
		if err != nil {
			errorResponse(w, http.StatusInternalServerError, "server_error", "could not make a handle")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"handle": handle})
	}
}

// HandleForgetReachHandle deletes a handle; holding it is the authority.
//
//	POST /session/reach-handle/forget {"handle"}
func HandleForgetReachHandle(reach ReachStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Handle string `json:"handle"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&body); err == nil && body.Handle != "" && len(body.Handle) <= 64 {
			reach.ForgetReachHandle(body.Handle)
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

// HandleForgetMyReachHandles deletes every handle of the wallet's identity:
// no browser can then ask for a notification sign-in of it.
//
//	DELETE /wallet/reach-handles   Authorization: Bearer wallet:<token>
func HandleForgetMyReachHandles(reach ReachStore, entry WalletSessionEntry) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer wallet:")
		if !ok || tok == "" {
			errorResponse(w, http.StatusUnauthorized, "invalid_token", "a wallet session is required")
			return
		}
		userID, _, ok := entry(tok)
		if !ok {
			errorResponse(w, http.StatusUnauthorized, "invalid_token", "a wallet session is required")
			return
		}
		reach.ForgetReachHandles(userID)
		w.WriteHeader(http.StatusNoContent)
	}
}

// reachStore is the database for notification sign-ins; nil turns them off.
var reachStore ReachStore

// SetReachStore turns notification sign-ins on (main.go).
func SetReachStore(r ReachStore) { reachStore = r }
