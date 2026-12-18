// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package recovery

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"time"
)

// Invites: the other way to add a phone. Instead of the old phone scanning the
// new phone's QR code, the old phone (signed in, inside an "Add a device" its
// holder started) opens an invite and shows it as a QR code; the new phone
// scans it and posts here the same pairing link its own QR code would carry.
// The old phone reads the link with the invite's read token and goes on as if
// it had scanned it: the key-hash check, the check code typed from the new
// phone, Face ID, the sealed transfer into the new phone's slot.
//
// Whoever sees the invite's QR code can post a link of their own first (the
// first write wins). The code the holder types on the old phone, read off the
// new phone in their hand, is what refuses it: a link that is not the new
// phone's gives another code, and the new phone, refused by the used invite,
// shows none.
//
// Invites live in memory like pairing slots, one per account at a time, and
// are never logged, the link included.

const (
	invitesPerUser = 30
	invitesPerIP   = 30
	// maxInviteBody bounds a posted link: a version 2 link with holder keys
	// is a few hundred bytes.
	maxInviteBody = 4096
)

type pairingInvite struct {
	userID    string
	readToken [32]byte // SHA-256 of the token
	link      string
	expiresAt time.Time
}

var (
	inviteB64 = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
	// The holder keys in a link: SEC1 uncompressed P-256, base64url.
	inviteP256 = regexp.MustCompile(`^[A-Za-z0-9_-]{87}$`)
)

// HandleOpenInvite opens an invite for the caller's account, cancelling any it
// had open.
// POST /devices/invite  (wallet session or bearer) → {"invite", "read_token", "expires_in"}
func (h *Handler) HandleOpenInvite(w http.ResponseWriter, r *http.Request) {
	userID := h.authenticateBearer(w, r)
	if userID == "" {
		return
	}
	if !h.allow(w, r, "invite-user", userID, invitesPerUser) || !h.allow(w, r, "invite-ip", clientIP(r), invitesPerIP) {
		return
	}
	id, token := randomID(), randomID()
	now := time.Now()
	h.devices.mu.Lock()
	h.devices.sweep(now)
	if old, ok := h.devices.inviteOf[userID]; ok {
		delete(h.devices.invites, old)
	}
	h.devices.invites[id] = &pairingInvite{userID: userID, readToken: sha256.Sum256([]byte(token)), expiresAt: now.Add(pairingTTL)}
	h.devices.inviteOf[userID] = id
	h.devices.mu.Unlock()
	writeJSONStatus(w, http.StatusOK, map[string]any{"invite": id, "read_token": token, "expires_in": int(pairingTTL.Seconds())})
}

// HandleFillInvite takes the new phone's pairing link, once. The new phone has
// no account yet, so no session: the link must name an open version 2 slot on
// this server, by the SHA-256 of its key.
// PUT /devices/invite/{invite}  {"link": "privasys-wallet://pair?v=2&s=…&h=…[&a=…&r=…]"}
// → 200 | 400 | 404 (unknown or expired) | 409 (already used)
func (h *Handler) HandleFillInvite(w http.ResponseWriter, r *http.Request) {
	if !h.allow(w, r, "pair-ip", clientIP(r), pairingsPerIP) {
		return
	}
	var req struct {
		Link string `json:"link"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, maxInviteBody)).Decode(&req); err != nil {
		writeJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	slot, keyHash, ok := parseInviteLink(req.Link)
	if !ok {
		writeJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "link must be a version 2 pairing link"})
		return
	}
	now := time.Now()
	h.devices.mu.Lock()
	defer h.devices.mu.Unlock()
	inv, ok := h.devices.invites[r.PathValue("invite")]
	if !ok || now.After(inv.expiresAt) {
		writeJSONStatus(w, http.StatusNotFound, map[string]string{"error": "invite expired"})
		return
	}
	if inv.link != "" {
		writeJSONStatus(w, http.StatusConflict, map[string]string{"error": "invite already used"})
		return
	}
	s, ok := h.devices.pairings[slot]
	if !ok || s.version != 2 || now.After(s.expiresAt) || s.blob != "" {
		writeJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "the link names no open pairing"})
		return
	}
	pk, err := decodeB64URL(s.receiverKey)
	sum := sha256.Sum256(pk)
	if err != nil || subtle.ConstantTimeCompare(sum[:], keyHash) != 1 {
		writeJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "the link names no open pairing"})
		return
	}
	inv.link = req.Link
	writeJSONStatus(w, http.StatusOK, map[string]string{"status": "sent"})
}

// HandleReadInvite gives the old phone the new phone's link and closes the
// invite. Answers only with the read token (header X-Pairing-Token), and as if
// the invite did not exist otherwise.
// GET /devices/invite/{invite}  → 200 {"link"} | 202 (waiting) | 404
func (h *Handler) HandleReadInvite(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("invite")
	h.devices.mu.Lock()
	defer h.devices.mu.Unlock()
	inv, ok := h.devices.invites[id]
	if ok {
		got := sha256.Sum256([]byte(r.Header.Get("X-Pairing-Token")))
		ok = subtle.ConstantTimeCompare(got[:], inv.readToken[:]) == 1
	}
	if !ok || time.Now().After(inv.expiresAt) {
		writeJSONStatus(w, http.StatusNotFound, map[string]string{"error": "invite expired"})
		return
	}
	if inv.link == "" {
		writeJSONStatus(w, http.StatusAccepted, map[string]string{"status": "waiting"})
		return
	}
	h.devices.dropInvite(id)
	writeJSONStatus(w, http.StatusOK, map[string]string{"link": inv.link})
}

// HandleCloseInvite drops the caller's invite: "Add a device" closed or timed
// out on the old phone. Always 204, whether or not there was one.
// DELETE /devices/invite/{invite}  (wallet session or bearer; header X-Pairing-Token)
func (h *Handler) HandleCloseInvite(w http.ResponseWriter, r *http.Request) {
	userID := h.authenticateBearer(w, r)
	if userID == "" {
		return
	}
	id := r.PathValue("invite")
	h.devices.mu.Lock()
	if inv, ok := h.devices.invites[id]; ok && inv.userID == userID {
		got := sha256.Sum256([]byte(r.Header.Get("X-Pairing-Token")))
		if subtle.ConstantTimeCompare(got[:], inv.readToken[:]) == 1 {
			h.devices.dropInvite(id)
		}
	}
	h.devices.mu.Unlock()
	w.WriteHeader(http.StatusNoContent)
}

// dropInvite removes an invite and its account's pointer to it. Holds mu.
func (s *deviceState) dropInvite(id string) {
	if inv, ok := s.invites[id]; ok {
		if s.inviteOf[inv.userID] == id {
			delete(s.inviteOf, inv.userID)
		}
		delete(s.invites, id)
	}
}

// parseInviteLink reads a version 2 pairing link strictly: the scheme and host,
// v=2, a slot, the key's SHA-256, and either both holder keys or neither, each
// parameter once and nothing else.
func parseInviteLink(link string) (slot string, keyHash []byte, ok bool) {
	if link == "" || len(link) > maxInviteBody {
		return "", nil, false
	}
	u, err := url.Parse(link)
	if err != nil || u.Scheme != "privasys-wallet" || u.Host != "pair" || (u.Path != "" && u.Path != "/") || u.Fragment != "" || u.User != nil {
		return "", nil, false
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return "", nil, false
	}
	for k, vs := range q {
		switch k {
		case "v", "s", "h", "a", "r":
		default:
			return "", nil, false
		}
		if len(vs) != 1 {
			return "", nil, false
		}
	}
	if q.Get("v") != "2" {
		return "", nil, false
	}
	slot = q.Get("s")
	if len(slot) < 16 || len(slot) > 64 || !inviteB64.MatchString(slot) {
		return "", nil, false
	}
	keyHash, err = base64.RawURLEncoding.DecodeString(q.Get("h"))
	if err != nil || len(keyHash) != sha256.Size {
		return "", nil, false
	}
	_, hasA := q["a"]
	_, hasR := q["r"]
	if hasA != hasR {
		return "", nil, false
	}
	if hasA && (!inviteP256.MatchString(q.Get("a")) || !inviteP256.MatchString(q.Get("r"))) {
		return "", nil, false
	}
	return slot, keyHash, true
}
