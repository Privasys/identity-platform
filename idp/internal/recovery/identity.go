// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package recovery

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/Privasys/idp/internal/store"
)

// Identity recovery keys: proving ONE identity is yours, without saying which
// other identities are yours too.
//
// The wallet presents a different identity to each relying party, and only the
// wallet knows they belong to one person. Each identity registers, once, an
// Ed25519 public key the wallet derives from its seed and the relying party.
// The challenges issued here are signed with that key: to put a new phone's
// passkey on the identity beside the others (enrolment), or to remove a phone
// and move the key to a new epoch (revocation, devices.go). After a phrase
// recovery the new phone revokes every other phone on every identity, so a
// lost phone holding the old key is shut out. The server sees unrelated
// requests: the keys are independent to anyone without the seed, and nothing
// in a request names another identity.

const (
	identityChallengeTTL = 5 * time.Minute

	// Attempts per rolling day. A holder recovering after a lost phone brings
	// back a handful of identities from one address, one at a time as they
	// sign in; these leave room for that and stop a scan.
	identityAttemptsPerIP       = 60
	identityAttemptsPerIdentity = 10
	phraseAttemptsPerIP         = 20
)

type identityChallenge struct {
	userID    string
	expiresAt time.Time
}

type identityChallengeStore struct {
	mu sync.Mutex
	m  map[string]identityChallenge // hex(challenge) → entry
}

func newIdentityChallengeStore() *identityChallengeStore {
	return &identityChallengeStore{m: make(map[string]identityChallenge)}
}

func (s *identityChallengeStore) put(challenge []byte, userID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	for k, v := range s.m {
		if now.After(v.expiresAt) {
			delete(s.m, k)
		}
	}
	s.m[hex.EncodeToString(challenge)] = identityChallenge{userID: userID, expiresAt: now.Add(identityChallengeTTL)}
}

// pop returns the challenge's identity and forgets it, so a challenge is used
// at most once, whatever the outcome.
func (s *identityChallengeStore) pop(challenge []byte) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := hex.EncodeToString(challenge)
	e, ok := s.m[key]
	delete(s.m, key)
	if !ok || time.Now().After(e.expiresAt) {
		return "", false
	}
	return e.userID, true
}

func decodeB64URL(s string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
}

func writeJSONStatus(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// HandleSetIdentityKey registers the calling identity's recovery public key.
// PUT /recovery/identity-key  {"public_key": "<base64url, 32 bytes>"}
// (requires the identity's own wallet session or JWT bearer)
//
// Set once. The same key again answers 200; a different one 409, so a stolen
// session cannot swap in a key of its own.
func (h *Handler) HandleSetIdentityKey(w http.ResponseWriter, r *http.Request) {
	userID := h.authenticateBearer(w, r)
	if userID == "" {
		return
	}
	var req struct {
		PublicKey string `json:"public_key"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
		writeJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	pub, err := decodeB64URL(req.PublicKey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		writeJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "public_key must be a base64url Ed25519 public key"})
		return
	}
	switch err := h.db.SetIdentityRecoveryKey(userID, pub); {
	case errors.Is(err, store.ErrRecoveryKeyMismatch):
		log.Printf("[recovery] identity key: another key is set for user %s…", userID[:min(8, len(userID))])
		writeJSONStatus(w, http.StatusConflict, map[string]string{"error": err.Error()})
	case err != nil:
		log.Printf("[recovery] set identity key: %v", err)
		writeJSONStatus(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
	default:
		writeJSONStatus(w, http.StatusOK, map[string]any{"status": "stored"})
	}
}

// HandleBeginIdentityRecovery issues a challenge for one identity.
// POST /recovery/identity/begin  {"user_id": "..."}
// → 200 {"challenge": "<base64url>", "expires_in": 300}
// → 404 when the identity has no recovery key (it predates them, or never existed)
func (h *Handler) HandleBeginIdentityRecovery(w http.ResponseWriter, r *http.Request) {
	var req struct {
		UserID string `json:"user_id"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil || req.UserID == "" || len(req.UserID) > 128 {
		writeJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "user_id is required"})
		return
	}
	if !h.allow(w, r, "identity-ip", clientIP(r), identityAttemptsPerIP) ||
		!h.allow(w, r, "identity-user", req.UserID, identityAttemptsPerIdentity) {
		return
	}
	pub, err := h.db.GetIdentityRecoveryKey(req.UserID)
	if err != nil {
		log.Printf("[recovery] identity key lookup: %v", err)
		writeJSONStatus(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	if pub == nil {
		writeJSONStatus(w, http.StatusNotFound, map[string]string{"error": "this identity has no recovery key"})
		return
	}
	challenge := make([]byte, 32)
	if _, err := rand.Read(challenge); err != nil {
		writeJSONStatus(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	h.identityChallenges.put(challenge, req.UserID)
	writeJSONStatus(w, http.StatusOK, map[string]any{
		"challenge":  base64.RawURLEncoding.EncodeToString(challenge),
		"expires_in": int(identityChallengeTTL.Seconds()),
	})
}

// allow counts an attempt against key and answers 429 once the day's limit is
// reached. The key is stored hashed: the table holds no addresses or ids.
func (h *Handler) allow(w http.ResponseWriter, r *http.Request, kind, value string, limit int) bool {
	sum := sha256.Sum256([]byte(kind + "\x00" + value))
	key := hex.EncodeToString(sum[:])
	n, err := h.db.CheckRecoveryRateLimit(key)
	if err != nil {
		log.Printf("[recovery] rate limit check: %v", err)
		return true // a broken counter must not lock holders out
	}
	if n >= limit {
		w.Header().Set("Retry-After", "3600")
		writeJSONStatus(w, http.StatusTooManyRequests, map[string]string{"error": "too many recovery attempts; try again later"})
		return false
	}
	if err := h.db.RecordRecoveryAttempt(key); err != nil {
		log.Printf("[recovery] rate limit record: %v", err)
	}
	return true
}

// clientIP trusts the last hop of X-Forwarded-For, which is the one our own
// reverse proxy wrote; earlier entries are whatever the caller claimed.
func clientIP(r *http.Request) string {
	if fwd := r.Header.Get("X-Forwarded-For"); fwd != "" {
		parts := strings.Split(fwd, ",")
		if ip := strings.TrimSpace(parts[len(parts)-1]); ip != "" {
			return ip
		}
	}
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return host
	}
	return r.RemoteAddr
}

// Identity index endpoints.
//
// Identities created before this existed have random handles, which no seed
// can re-derive. The wallet keeps the list of those it held, encrypted under a
// key derived from the sovereign data root, on the main account: a recovered
// phone restores the root from the phrase-wrapped backup, reads the list, and
// recovers each of those identities by its key. The list only ever shrinks or
// stays the same: every identity made since is derived.
//
// Opaque ciphertext to the IdP. It is stored on the main account, which the
// IdP knows, but it cannot read which identities are in it.

const maxIdentityIndexBytes = 16 * 1024

// HandlePutIdentityIndex stores (replaces) the caller's identity index.
// PUT /recovery/identity-index  (requires wallet sessionToken or JWT bearer)
func (h *Handler) HandlePutIdentityIndex(w http.ResponseWriter, r *http.Request) {
	userID := h.authenticateBearer(w, r)
	if userID == "" {
		return
	}
	var req struct {
		Blob string `json:"blob"`
		// Version is the stored version this write replaces (0: none yet).
		// Wallets before devices omit it and write unconditionally.
		Version *int64 `json:"version"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, maxIdentityIndexBytes+1024)).Decode(&req); err != nil {
		writeJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	if req.Blob == "" || len(req.Blob) > maxIdentityIndexBytes || !backupBlobShape.MatchString(req.Blob) {
		writeJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "blob must be non-empty base64url, at most 16KiB"})
		return
	}
	putVersioned(w, h.db, "identity_indexes", userID, req.Blob, req.Version)
}

// HandleGetIdentityIndex returns the caller's identity index, 404 when none.
// GET /recovery/identity-index  (requires wallet sessionToken or JWT bearer)
func (h *Handler) HandleGetIdentityIndex(w http.ResponseWriter, r *http.Request) {
	userID := h.authenticateBearer(w, r)
	if userID == "" {
		return
	}
	blob, version, err := h.db.GetVersioned("identity_indexes", userID)
	if err != nil {
		writeJSONStatus(w, http.StatusInternalServerError, map[string]string{"error": "failed to load identity index"})
		return
	}
	if blob == "" {
		writeJSONStatus(w, http.StatusNotFound, map[string]string{"error": "no identity index stored"})
		return
	}
	writeJSONStatus(w, http.StatusOK, map[string]any{"blob": blob, "version": version})
}
