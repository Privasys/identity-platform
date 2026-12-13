// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package wia

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/Privasys/idp/internal/tokens"
)

// WalletSessionResolver resolves an opaque `wallet:<token>` bearer to a user id
// (the fido2 handler's resolver). Enrolment is gated to a signed-in wallet
// session; the user id is used for that gate and to key the record of an
// attested Android holder key (attested.go). It is never placed in the WIA,
// which identifies a wallet INSTANCE, not an account (§3.3).
type WalletSessionResolver func(token string) (string, bool)

const (
	challengeTTL  = 5 * time.Minute
	defaultWIATTL = 48 * time.Hour
	maxBody       = 1 << 16
)

// Handler serves the WIA challenge + enrolment endpoints and issues WIAs with
// the wallet-provider signing key.
type Handler struct {
	issuer  *tokens.Issuer // wallet-provider issuer (distinct from the OIDC issuer)
	resolve WalletSessionResolver
	policy  AttestPolicy
	shadow  *Shadow
	keys    *AttestedKeys
	appKeys *AppAttestKeys
	ttl     time.Duration
	ch      *challengeStore
}

// Config configures the WIA handler.
type Config struct {
	Issuer   *tokens.Issuer
	Resolver WalletSessionResolver
	Policy   AttestPolicy
	TTL      time.Duration
	// Shadow, in soft mode, counts what strict mode would decide for each
	// accepted enrolment. Nil counts nothing.
	Shadow *Shadow
	// AttestedKeys records attested Android holder keys for renewal. Nil
	// renews nothing: every enrolment then needs a fresh attestation.
	AttestedKeys *AttestedKeys
	// AppAttestKeys records each account's latest strict-checked iOS App
	// Attest key for /wia/key-attestation. Nil turns that route off.
	AppAttestKeys *AppAttestKeys
}

// New creates a WIA handler.
func New(cfg Config) *Handler {
	ttl := cfg.TTL
	if ttl <= 0 {
		ttl = defaultWIATTL
	}
	return &Handler{
		issuer:  cfg.Issuer,
		resolve: cfg.Resolver,
		policy:  cfg.Policy,
		shadow:  cfg.Shadow,
		keys:    cfg.AttestedKeys,
		appKeys: cfg.AppAttestKeys,
		ttl:     ttl,
		ch:      newChallengeStore(),
	}
}

// ── challenge store (in-memory, single-use, TTL) ──────────────────────────

type challengeStore struct {
	mu sync.Mutex
	m  map[string]time.Time // challenge (b64url) → expiry
}

func newChallengeStore() *challengeStore {
	return &challengeStore{m: make(map[string]time.Time)}
}

func (s *challengeStore) issue() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	c := base64.RawURLEncoding.EncodeToString(b)
	s.mu.Lock()
	// Opportunistic sweep so the map cannot grow unbounded.
	now := time.Now()
	for k, exp := range s.m {
		if now.After(exp) {
			delete(s.m, k)
		}
	}
	s.m[c] = now.Add(challengeTTL)
	s.mu.Unlock()
	return c, nil
}

// consume returns true and removes the challenge if it exists and is unexpired.
func (s *challengeStore) consume(c string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	exp, ok := s.m[c]
	if !ok {
		return false
	}
	delete(s.m, c)
	return time.Now().Before(exp)
}

// ── auth ──────────────────────────────────────────────────────────────────

// authWallet requires a valid `Authorization: Bearer wallet:<token>` and
// returns the resolved user id.
func (h *Handler) authWallet(r *http.Request) (string, bool) {
	auth := r.Header.Get("Authorization")
	const p = "Bearer wallet:"
	if !strings.HasPrefix(auth, p) || h.resolve == nil {
		return "", false
	}
	return h.resolve(strings.TrimPrefix(auth, p))
}

// ── endpoints ─────────────────────────────────────────────────────────────

// HandleChallenge (POST /wia/challenge) returns a fresh, single-use enrolment
// challenge the wallet binds into both the device attestation and the holder
// proof-of-possession.
func (h *Handler) HandleChallenge(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.authWallet(r); !ok {
		writeErr(w, http.StatusUnauthorized, "a wallet session is required")
		return
	}
	c, err := h.ch.issue()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "failed to generate challenge")
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"challenge":  c,
		"expires_in": int(challengeTTL.Seconds()),
	})
}

type enrolRequest struct {
	Platform      string      `json:"platform"`   // ios | android
	HolderPub     string      `json:"holder_pub"` // base64url SEC1 uncompressed P-256
	Challenge     string      `json:"challenge"`  // the /wia/challenge value (base64url)
	HolderSig     string      `json:"holder_sig"` // base64url ECDSA(DER) over the challenge
	Attestation   Attestation `json:"attestation"`
	WalletVersion string      `json:"wallet_version"`
	// KeyProtection says how the holder key gates its use: "biometric" (the
	// default when absent, as every wallet before 1.4.35) or "passcode" (the
	// phone has no usable biometric; the device passcode unlocks the key).
	// Reported, never verified: it lets a relying party that needs a
	// biometric refuse, and keeps a phone without one usable everywhere else.
	KeyProtection string `json:"key_protection"`
}

type enrolResponse struct {
	WIA       string `json:"wia"`
	ExpiresAt int64  `json:"expires_at"`
	Level     string `json:"level"`
}

// HandleEnrol (POST /wia/enrol) validates the device attestation + holder
// proof-of-possession and issues a WIA bound to the holder key.
func (h *Handler) HandleEnrol(w http.ResponseWriter, r *http.Request) {
	userID, ok := h.authWallet(r)
	if !ok {
		writeErr(w, http.StatusUnauthorized, "a wallet session is required")
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBody))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "failed to read body")
		return
	}
	var req enrolRequest
	if err := json.Unmarshal(body, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if req.Platform != "ios" && req.Platform != "android" {
		writeErr(w, http.StatusBadRequest, "platform must be 'ios' or 'android'")
		return
	}

	// Fresh, single-use challenge (anti-replay).
	if req.KeyProtection == "" {
		req.KeyProtection = "biometric"
	}
	if req.KeyProtection != "biometric" && req.KeyProtection != "passcode" {
		writeErr(w, http.StatusBadRequest, "key_protection must be 'biometric' or 'passcode'")
		return
	}
	if req.Challenge == "" || !h.ch.consume(req.Challenge) {
		writeErr(w, http.StatusBadRequest, "unknown or expired challenge")
		return
	}
	challengeBytes, err := base64.RawURLEncoding.DecodeString(req.Challenge)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "malformed challenge")
		return
	}

	holderPub, holderRaw, err := parseHolderPub(req.HolderPub)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}

	// Proof of possession of the holder key over the fresh challenge.
	sig, err := decodeB64Any(req.HolderSig)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "malformed holder_sig")
		return
	}
	if err := verifyHolderPoP(holderPub, challengeBytes, sig); err != nil {
		writeErr(w, http.StatusForbidden, err.Error())
		return
	}

	// An Android holder key on record renews from its recorded chain, checked
	// again in full against the challenge it was made for; the proof of
	// possession above is over the new challenge. A chain with another leaf is
	// a new attestation, against the new challenge.
	att, devChallenge := req.Attestation, challengeBytes
	var spki []byte
	var renewal bool
	if req.Platform == "android" && h.keys != nil {
		if spki, err = SPKIHash(holderPub); err != nil {
			writeErr(w, http.StatusBadRequest, "holder key cannot be encoded")
			return
		}
		rec, err := h.keys.Get(userID, spki)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "attested key record unavailable")
			return
		}
		// A record past MaxAttestedAge no longer renews: the key must be
		// attested afresh, so a chain is never the only evidence for long.
		if rec != nil && time.Since(rec.CreatedAt) > MaxAttestedAge {
			rec = nil
		}
		if rec != nil && (len(att.ChainB64) == 0 || sameLeaf(att.ChainB64, rec.Chain)) {
			att = Attestation{ChainB64: rec.Chain}
			devChallenge = rec.Challenge
			renewal = true
		}
	}

	// Device attestation: genuine hardware + genuine app, bound to this holder key.
	level, err := ValidateDevice(req.Platform, att, devChallenge, holderRaw, holderPub, h.policy)
	if err != nil {
		// reason is a stable code (ReasonOf) a wallet can act on: on
		// android-challenge it makes a new attested key once and retries.
		writeJSON(w, http.StatusForbidden, map[string]string{
			"error": "device attestation rejected: " + err.Error(), "reason": ReasonOf(err),
		})
		return
	}
	strictOK := h.policy.StrictFor(req.Platform)
	if !strictOK {
		verdict := ShadowVerdict(req.Platform, att, devChallenge, holderRaw, holderPub, h.policy)
		h.shadow.Record(req.Platform, req.WalletVersion, verdict)
		strictOK = verdict == "ok"
	}
	// Record a key whose chain passed the strict checks, enforced or not, so
	// renewals are checked from its record in either mode.
	if spki != nil && strictOK && len(att.ChainB64) > 0 {
		now := time.Now()
		if renewal {
			err = h.keys.Checked(userID, spki, now)
		} else {
			err = h.keys.Put(userID, spki, AttestedKey{Chain: att.ChainB64, Challenge: challengeBytes}, now)
		}
		if err != nil {
			log.Printf("wia: attested key record: %v", err)
		}
	}
	// An iOS App Attest key that passed the strict checks is kept for F5
	// per-key attestation (keyattest.go).
	if req.Platform == "ios" && strictOK && att.AttObjectB64 != "" {
		h.recordAppAttestKey(userID, att, time.Now())
	}

	exp := time.Now().Add(h.ttl)
	jwtStr, err := h.issuer.IssueWIA(tokens.WIAClaims{
		HolderJWK:     tokens.ECPublicJWK(holderPub),
		Level:         level,
		Platform:      req.Platform,
		WalletVersion: req.WalletVersion,
		KeyProtection: req.KeyProtection,
		TTL:           h.ttl,
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "failed to issue WIA")
		return
	}
	writeJSON(w, http.StatusOK, enrolResponse{WIA: jwtStr, ExpiresAt: exp.Unix(), Level: level})
}

// HandleJWKS serves the wallet-provider signing key so verifiers can be
// provisioned with it (via /configure) and relying parties can pin it.
func (h *Handler) HandleJWKS(w http.ResponseWriter, r *http.Request) {
	h.issuer.HandleJWKS(w, r)
}

// ── small helpers ─────────────────────────────────────────────────────────

func decodeB64Any(s string) ([]byte, error) {
	if b, err := base64.RawURLEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	if b, err := base64.URLEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	if b, err := base64.StdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.RawStdEncoding.DecodeString(s)
}

func writeJSON(w http.ResponseWriter, code int, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}
