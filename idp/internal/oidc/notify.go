// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package oidc

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Privasys/idp/internal/caller"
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
// identity it notified. The holder then picks, from three, the number the
// browser shows; privasys.id checks it before it issues anything, and a wrong
// or missing pick ends the sign-in.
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
	code     string
	choices  [3]string
	relay    map[string]string
	rings    int
	lastRing time.Time
}

// matchNumber is a two-digit number from crypto/rand.
func matchNumber() string {
	n, err := rand.Int(rand.Reader, big.NewInt(100))
	if err != nil {
		panic(err)
	}
	return fmt.Sprintf("%02d", n.Int64())
}

// newNotifyState takes the sign-in's code and draws two distinct decoys.
func newNotifyState(userID, code string, relay map[string]string) *notifyState {
	n := &notifyState{userID: userID, relay: relay, code: code}
	n.choices[0] = n.code
	for i := 1; i < 3; {
		d := matchNumber()
		if d != n.choices[0] && d != n.choices[1] {
			n.choices[i] = d
			i++
		}
	}
	return n
}

// shuffled is the three numbers in a fresh random order.
func (n *notifyState) shuffled() []string {
	out := []string{n.choices[0], n.choices[1], n.choices[2]}
	for i := len(out) - 1; i > 0; i-- {
		j, err := rand.Int(rand.Reader, big.NewInt(int64(i+1)))
		if err != nil {
			panic(err)
		}
		out[i], out[j.Int64()] = out[j.Int64()], out[i]
	}
	return out
}

// fallbackKey makes the code shown for a sign-in this server does not hold.
var fallbackKey = func() []byte {
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		panic(err)
	}
	return k
}()

// fallbackCode is a stable code for a session id this server does not hold.
func fallbackCode(id string) string {
	m := hmac.New(sha256.New, fallbackKey)
	m.Write([]byte(id))
	sum := m.Sum(nil)
	return fmt.Sprintf("%02d", (int(sum[0])<<8|int(sum[1]))%100)
}

// ring is a notify call for sign-in id by a handle that resolved to userID,
// clientID and origin (all "" for a handle that did not). code is what the
// browser shows: one per sign-in, the same whatever the handle, so the answer
// tells nothing about the handle. send says whether to notify now: only for a
// pending sign-in of the handle's client and origin, by its first identity.
func (ss *SessionStore) ring(id, userID, clientID, origin string, relay map[string]string, now time.Time) (code string, exp time.Time, send bool) {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	s, ok := ss.sessions[id]
	if !ok || now.After(s.ExpiresAt) {
		return fallbackCode(id), time.Time{}, false
	}
	if s.matchCode == "" {
		s.matchCode = matchNumber()
	}
	if userID == "" || s.Authenticated || s.Facts.Device || s.Facts.Page == "" ||
		s.ClientID != clientID || s.Facts.Page != origin {
		return s.matchCode, time.Time{}, false
	}
	if s.notify == nil {
		s.notify = newNotifyState(userID, s.matchCode, relay)
	}
	n := s.notify
	if n.userID != userID {
		// Another identity's handle: it rings nothing, and learns nothing.
		return s.matchCode, time.Time{}, false
	}
	if n.rings >= notifyMaxRings || (n.rings > 0 && now.Sub(n.lastRing) < notifyResendAfter) {
		return n.code, s.ExpiresAt, false
	}
	n.rings++
	n.lastRing = now
	return n.code, s.ExpiresAt, true
}

// notified is the identity a pending sign-in notified, its relay fields and
// its numbers in a fresh order; ok is false when nobody was notified.
func (ss *SessionStore) notified(id string) (userID string, relay map[string]string, match []string, ok bool) {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	s, found := ss.sessions[id]
	if !found || s.notify == nil {
		return "", nil, nil, false
	}
	return s.notify.userID, s.notify.relay, s.notify.shuffled(), true
}

// MayComplete is the check before a wallet's sign-in issues anything. A
// sign-in nobody was notified for passes. A notified one passes only for the
// identity it notified, with the number the browser shows; anything else ends
// it, as a decline does. On a pass, the notification is dropped.
func (ss *SessionStore) MayComplete(id, userID, pick string) error {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	s, ok := ss.sessions[id]
	if !ok || s.notify == nil {
		return nil
	}
	if s.notify.userID != userID || pick == "" || pick != s.notify.code {
		delete(ss.sessions, id)
		return errMatch
	}
	s.notify = nil
	return nil
}

var errMatch = fmt.Errorf("the number did not match: this sign-in is over")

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

// DropNotify ends a sign-in's notification without a pick: only for a path
// where the person completes it in this browser themselves (a social
// provider), never for one a phone answers.
func (ss *SessionStore) DropNotify(id string) {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	if s, ok := ss.sessions[id]; ok {
		s.notify = nil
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
// The answer is always {"ok": true, "code": "NN"}, the number the browser
// shows: the same for an unknown handle, a sign-in it may not ring, no phone,
// or a limit, so it tells nothing about a handle or a holder.
func HandleNotify(ss *SessionStore, reach ReachStore, ringer SignInRinger) http.HandlerFunc {
	perIP := newCallerLimit(notifyPerIPMinute)
	perHandle := newWindowLimit(notifyPerHandle, notifyHandleWindow)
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
		var userID, clientID, origin string
		if ringer != nil && perIP.allow(caller.Address(r)) && perHandle.allow(handleKey(body.Handle)) {
			if u, c, o, ok := reach.ResolveReachHandle(body.Handle); ok {
				userID, clientID, origin = u, c, o
			}
		}
		code, exp, send := ss.ring(body.SessionID, userID, clientID, origin, body.Relay, time.Now())
		if send {
			go ringer(userID, body.SessionID, exp)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "code": code})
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
