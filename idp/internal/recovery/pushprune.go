// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

package recovery

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Privasys/idp/internal/store"
)

// A phone prunes the registrations of its own push token.
//
// privasys.id keeps one registration per identity and phone, written when the
// wallet registers that identity. Nothing removed a registration for an
// identity the phone no longer holds (a reinstall, a restore, an identity
// removed): privasys.id kept sealing pushes to it that the phone could not
// open, and the phone had no session to unregister it with.
//
// Only the device that receives a token's pushes may prune it: it proves
// itself with the token's binding key (pushbind.go), proven by a nonce that
// only that device saw. It first asks for one opaque handle per identity on
// its token, then names the handles of the identities it does not hold. No
// identity id leaves privasys.id, and the phone never says which identities it
// holds. Nothing is dropped for its age.

const (
	pushPruneLabelList = "privasys-push-registrations/v1"
	pushPruneLabelDrop = "privasys-push-drop/v1"
	// pushPruneDailyLimit counts both routes together, per token.
	pushPruneDailyLimit = 24
	pushPruneMaxHandles = 256
)

var pushHandleForm = regexp.MustCompile(`^[0-9a-f]{64}$`)

// PushRegistrationHandle is the opaque name of one identity's registration of
// a token: sha256(token || 0x00 || user_id), lower-case hex.
func PushRegistrationHandle(token, userID string) string {
	sum := sha256.Sum256([]byte(token + "\x00" + userID))
	return hex.EncodeToString(sum[:])
}

// pushPruneListText is what a wallet signs to list its token's handles.
// issued_at is decimal ASCII seconds, as in every push signature.
func pushPruneListText(token string, issuedAt int64) []byte {
	return []byte(pushPruneLabelList + "\n" + token + "\n" + strconv.FormatInt(issuedAt, 10))
}

// pushPruneDropText is what a wallet signs to drop handles. Handles are
// fixed-length hex, so joining them with "," is unambiguous.
func pushPruneDropText(token string, issuedAt int64, handles []string) []byte {
	return []byte(pushPruneLabelDrop + "\n" + token + "\n" + strconv.FormatInt(issuedAt, 10) + "\n" + strings.Join(handles, ","))
}

// pushTokenLogName names a token in the log without the token.
func pushTokenLogName(token string) string {
	sum := sha256.Sum256([]byte("privasys-push-log/v1\x00" + token))
	return hex.EncodeToString(sum[:8])
}

// RegisterPushPruneRoutes adds the two routes a phone prunes its token with.
func (h *Handler) RegisterPushPruneRoutes(mux interface {
	HandleFunc(pattern string, handler func(http.ResponseWriter, *http.Request))
}) {
	mux.HandleFunc("POST /push-token/registrations", h.HandleListPushRegistrations)
	mux.HandleFunc("POST /push-token/drop", h.HandleDropPushRegistrations)
}

// pushPruneAuth checks a prune request's proof: bind_pub is exactly the
// token's recorded key (it selects nothing), issued_at is within the window,
// and sig is that key's Ed25519 signature over text. Every refusal gives the
// caller the same answer.
func (h *Handler) pushPruneAuth(token, bindPub, sig string, issuedAt int64, text []byte) (bool, string) {
	recorded := h.db.PushTokenBindKey(token)
	if recorded == "" {
		return false, "the token has no proven key"
	}
	if bindPub != recorded {
		return false, "bind_pub is not the token's proven key"
	}
	key, ok := pushBindKey(recorded)
	if !ok {
		return false, "the recorded key is not well formed"
	}
	raw, ok := pushBindSig(sig)
	if !ok {
		return false, "sig is not well formed"
	}
	age := pushBinds.now().Sub(time.Unix(issuedAt, 0))
	if age <= -pushRegisterWindow || age >= pushRegisterWindow {
		return false, "issued_at is outside the window"
	}
	if !ed25519.Verify(key, text, raw) {
		return false, "the signature is not by the token's key"
	}
	return true, ""
}

func validPushTokenField(token string) bool {
	return token != "" && len(token) <= 256 && !strings.ContainsAny(token, "\n\x00")
}

// HandleListPushRegistrations answers a phone with the handles of every
// identity registered on its token, bound or not.
//
// POST /push-token/registrations {"push_token", "bind_pub", "issued_at", "sig"}
func (h *Handler) HandleListPushRegistrations(w http.ResponseWriter, r *http.Request) {
	var req struct {
		PushToken string `json:"push_token"`
		BindPub   string `json:"bind_pub"`
		IssuedAt  int64  `json:"issued_at"`
		Sig       string `json:"sig"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2048)).Decode(&req); err != nil || !validPushTokenField(req.PushToken) {
		writeJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "push_token, bind_pub, issued_at and sig are required"})
		return
	}
	if ok, why := h.pushPruneAuth(req.PushToken, req.BindPub, req.Sig, req.IssuedAt, pushPruneListText(req.PushToken, req.IssuedAt)); !ok {
		log.Printf("[push-prune] a listing was refused for token %s: %s", pushTokenLogName(req.PushToken), why)
		writeJSONStatus(w, http.StatusForbidden, map[string]string{"error": "not allowed"})
		return
	}
	// Counted only once the device has proven itself, so knowing a token is
	// not enough to use up its phone's allowance.
	if !h.allow(w, r, "push-prune", req.PushToken, pushPruneDailyLimit) {
		return
	}
	ids, err := h.db.PushTokenUserIDs(req.PushToken)
	if err != nil {
		log.Printf("[push-prune] listing: %v", err)
		writeJSONStatus(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	handles := make([]string, 0, len(ids))
	for _, id := range ids {
		handles = append(handles, PushRegistrationHandle(req.PushToken, id))
	}
	sort.Strings(handles)
	writeJSONStatus(w, http.StatusOK, map[string]any{"handles": handles})
}

// HandleDropPushRegistrations deletes the registrations a phone names, on its
// own token only.
//
// POST /push-token/drop {"push_token", "handles", "bind_pub", "issued_at", "sig"}
//
// The list is strict: each handle 64 lower-case hex characters, sorted
// ascending with no repeats, non-empty, and every one on this token. Anything
// else is refused and nothing is deleted.
func (h *Handler) HandleDropPushRegistrations(w http.ResponseWriter, r *http.Request) {
	var req struct {
		PushToken string   `json:"push_token"`
		Handles   []string `json:"handles"`
		BindPub   string   `json:"bind_pub"`
		IssuedAt  int64    `json:"issued_at"`
		Sig       string   `json:"sig"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10)).Decode(&req); err != nil || !validPushTokenField(req.PushToken) {
		writeJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "push_token, handles, bind_pub, issued_at and sig are required"})
		return
	}
	if msg := checkHandleList(req.Handles); msg != "" {
		writeJSONStatus(w, http.StatusBadRequest, map[string]string{"error": msg})
		return
	}
	if ok, why := h.pushPruneAuth(req.PushToken, req.BindPub, req.Sig, req.IssuedAt, pushPruneDropText(req.PushToken, req.IssuedAt, req.Handles)); !ok {
		log.Printf("[push-prune] a drop was refused for token %s: %s", pushTokenLogName(req.PushToken), why)
		writeJSONStatus(w, http.StatusForbidden, map[string]string{"error": "not allowed"})
		return
	}
	if !h.allow(w, r, "push-prune", req.PushToken, pushPruneDailyLimit) {
		return
	}
	n, err := h.db.DropPushRegistrations(req.PushToken, func(ids []string) ([]string, bool) {
		if len(req.Handles) > len(ids) {
			return nil, false
		}
		byHandle := make(map[string]string, len(ids))
		for _, id := range ids {
			byHandle[PushRegistrationHandle(req.PushToken, id)] = id
		}
		drop := make([]string, 0, len(req.Handles))
		for _, hd := range req.Handles {
			id, ok := byHandle[hd]
			if !ok {
				return nil, false
			}
			drop = append(drop, id)
		}
		return drop, true
	})
	if errors.Is(err, store.ErrPushDropRefused) {
		log.Printf("[push-prune] a drop was refused for token %s: a handle is not on this token", pushTokenLogName(req.PushToken))
		writeJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "a handle is not on this token"})
		return
	}
	if err != nil {
		log.Printf("[push-prune] drop: %v", err)
		writeJSONStatus(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	// The trail: which token (hashed), how many rows. Never ids or handles.
	log.Printf("[push-prune] token %s: the phone dropped %d registration(s)", pushTokenLogName(req.PushToken), n)
	writeJSONStatus(w, http.StatusOK, map[string]any{"dropped": n})
}

// checkHandleList returns why a drop list is refused, or "".
func checkHandleList(handles []string) string {
	if len(handles) == 0 {
		return "handles must not be empty"
	}
	if len(handles) > pushPruneMaxHandles {
		return "too many handles"
	}
	for i, hd := range handles {
		if !pushHandleForm.MatchString(hd) {
			return "each handle must be 64 lower-case hex characters"
		}
		if i > 0 && handles[i-1] >= hd {
			return "handles must be sorted ascending, with no repeats"
		}
	}
	return ""
}
