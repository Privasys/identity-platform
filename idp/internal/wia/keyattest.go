// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package wia

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"time"

	"github.com/fxamacker/cbor/v2"
)

// iOS per-key hardware evidence for F5 issuance (design f5-verifier-proofs,
// section 3).
//
// The verifier cannot check an App Attest assertion itself: it needs the
// App Attest public key, which only privasys.id has seen (in the attestation
// object at WIA enrolment). So privasys.id keeps the App Attest key of each
// account's latest enrolment that passed the strict checks, and on request
// checks an assertion whose clientDataHash is
// SHA-256("privasys-key-attestation/v1\n" || key_hash || "\n" || c_nonce),
// key_hash being the holder key's
// RFC 7638 thumbprint as base64url text. It answers with a short statement
// (typ privasys-key-attestation+jwt) signed by the wallet-provider key, which
// the verifier pins: {key_hash, c_nonce, platform: "ios", iat}, no account or
// device identifier.
//
// Only the latest key is kept: the wallet resets its WIA-scoped App Attest
// key at every enrolment, so an older one is never used by a genuine wallet
// and is only worth stealing (Wallet, 2026-12-13).

// TypKeyAttestation is the statement's JOSE typ.
const TypKeyAttestation = "privasys-key-attestation+jwt"

// AppAttestKeys records each account's latest strict-checked App Attest key.
type AppAttestKeys struct{ db *sql.DB }

// NewAppAttestKeys creates the table if needed.
func NewAppAttestKeys(db *sql.DB) (*AppAttestKeys, error) {
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS wia_appattest_keys (
		user_id    TEXT PRIMARY KEY,
		key_id     BLOB NOT NULL,
		public_key BLOB NOT NULL,
		counter    INTEGER NOT NULL,
		created_at INTEGER NOT NULL
	)`); err != nil {
		return nil, err
	}
	return &AppAttestKeys{db: db}, nil
}

// Put replaces the account's key (counter 0: the key is new).
func (k *AppAttestKeys) Put(userID string, keyID, pubSEC1 []byte, now time.Time) error {
	_, err := k.db.Exec(`INSERT INTO wia_appattest_keys (user_id, key_id, public_key, counter, created_at)
		VALUES (?, ?, ?, 0, ?)
		ON CONFLICT(user_id) DO UPDATE SET key_id = excluded.key_id, public_key = excluded.public_key,
			counter = 0, created_at = excluded.created_at`, userID, keyID, pubSEC1, now.Unix())
	return err
}

type appAttestRecord struct {
	keyID, pub []byte
	counter    uint32
	created    time.Time
}

func (k *AppAttestKeys) get(userID string) (*appAttestRecord, error) {
	var r appAttestRecord
	var counter, created int64
	err := k.db.QueryRow(`SELECT key_id, public_key, counter, created_at FROM wia_appattest_keys WHERE user_id = ?`, userID).
		Scan(&r.keyID, &r.pub, &counter, &created)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	r.counter, r.created = uint32(counter), time.Unix(created, 0)
	return &r, nil
}

// advance moves the counter forward from exactly old to next, so two
// assertions with the same counter cannot both pass.
func (k *AppAttestKeys) advance(userID string, keyID []byte, old, next uint32) (bool, error) {
	res, err := k.db.Exec(`UPDATE wia_appattest_keys SET counter = ? WHERE user_id = ? AND key_id = ? AND counter = ?`,
		int64(next), userID, keyID, int64(old))
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

// appAttestKey reads the key id and public key (SEC1) out of an attestation
// object that already passed the strict checks.
func appAttestKey(att Attestation) (keyID, pubSEC1 []byte, err error) {
	raw, err := decodeB64Any(att.AttObjectB64)
	if err != nil {
		return nil, nil, err
	}
	var obj appAttestObject
	if err := cbor.Unmarshal(raw, &obj); err != nil || len(obj.AttStmt.X5c) == 0 {
		return nil, nil, errors.New("not an attestation object")
	}
	cert, err := x509.ParseCertificate(obj.AttStmt.X5c[0])
	if err != nil {
		return nil, nil, err
	}
	pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		return nil, nil, errors.New("not a P-256 key")
	}
	point, err := pub.ECDH()
	if err != nil {
		return nil, nil, err
	}
	sum := sha256.Sum256(point.Bytes())
	return sum[:], point.Bytes(), nil
}

// KeyAttestationClientData is what the assertion's clientDataHash covers:
// UTF-8 of "privasys-key-attestation/v1\n" + key_hash + "\n" + c_nonce. The
// label keeps an assertion the same App Attest key makes for another purpose
// from ever reading as this one (Security, 2026-12-13); key_hash is base64url
// and c_nonce printable ASCII, so neither holds a line break.
func KeyAttestationClientData(keyHash, cNonce string) []byte {
	return []byte("privasys-key-attestation/v1\n" + keyHash + "\n" + cNonce)
}

type keyAttestationRequest struct {
	KeyID     string `json:"key_id"`
	Assertion string `json:"assertion"`
	KeyHash   string `json:"key_hash"`
	CNonce    string `json:"c_nonce"`
}

// maxAssertionAuthData bounds an assertion's authenticator data: the 37-byte
// header and what iOS 27 appends after it.
const maxAssertionAuthData = 4096

type appAssertion struct {
	Signature         []byte `cbor:"signature"`
	AuthenticatorData []byte `cbor:"authenticatorData"`
}

// HandleKeyAttestation (POST /wia/key-attestation, wallet session) checks an
// App Attest assertion over a holder key and a c_nonce and returns the
// statement.
func (h *Handler) HandleKeyAttestation(w http.ResponseWriter, r *http.Request) {
	userID, ok := h.authWallet(r)
	if !ok {
		writeErr(w, http.StatusUnauthorized, "a wallet session is required")
		return
	}
	if h.appKeys == nil {
		writeErr(w, http.StatusServiceUnavailable, "key attestation is not available")
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBody))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "failed to read body")
		return
	}
	var req keyAttestationRequest
	if err := json.Unmarshal(body, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	stmt, code, err := h.keyAttestation(userID, req, time.Now())
	if err != nil {
		writeJSON(w, code, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"statement": stmt})
}

func validKeyHash(s string) bool {
	if len(s) != 43 {
		return false
	}
	for _, c := range s {
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

func validCNonce(s string) bool {
	if len(s) == 0 || len(s) > 512 {
		return false
	}
	for _, c := range s {
		if c < 0x21 || c > 0x7e {
			return false
		}
	}
	return true
}

func (h *Handler) keyAttestation(userID string, req keyAttestationRequest, now time.Time) (string, int, error) {
	if !validKeyHash(req.KeyHash) || !validCNonce(req.CNonce) || req.KeyID == "" || req.Assertion == "" {
		return "", http.StatusBadRequest, errors.New("key_id, assertion, key_hash (a base64url thumbprint) and c_nonce are required")
	}
	if h.policy.AppleTeamID == "" || h.policy.AppleBundleID == "" {
		return "", http.StatusServiceUnavailable, errors.New("key attestation is not configured")
	}
	rec, err := h.appKeys.get(userID)
	if err != nil {
		return "", http.StatusInternalServerError, errors.New("key record unavailable")
	}
	keyID, err := decodeB64Any(req.KeyID)
	if rec == nil || err != nil || !bytesEqual(keyID, rec.keyID) {
		return "", http.StatusForbidden, errors.New("no strict-checked App Attest key on record for this wallet")
	}
	if now.Sub(rec.created) > MaxAttestedAge {
		return "", http.StatusForbidden, errors.New("the App Attest key is too old; enrol again")
	}
	raw, err := decodeB64Any(req.Assertion)
	if err != nil {
		return "", http.StatusBadRequest, errors.New("assertion: bad base64")
	}
	var a appAssertion
	if err := cbor.Unmarshal(raw, &a); err != nil || len(a.Signature) == 0 {
		return "", http.StatusBadRequest, errors.New("assertion does not parse")
	}
	ad := a.AuthenticatorData
	// rpIdHash (32) | flags (1) | counter (4), then, from iOS 27, extension
	// data. The signature covers all of it (the nonce below), so what follows
	// the header is accepted as signed and not read.
	if len(ad) < 37 || len(ad) > maxAssertionAuthData {
		return "", http.StatusForbidden, errors.New("assertion authenticator data has the wrong length")
	}
	// As WebAuthn has it: bytes after the header exactly when the extension
	// data flag (ED, 0x80) is set.
	if (ad[32]&0x80 != 0) != (len(ad) > 37) {
		return "", http.StatusForbidden, errors.New("assertion authenticator data does not match its extension flag")
	}
	appID := sha256.Sum256([]byte(h.policy.AppleTeamID + "." + h.policy.AppleBundleID))
	if !bytesEqual(ad[0:32], appID[:]) {
		return "", http.StatusForbidden, errors.New("assertion is for another app")
	}
	counter := binary.BigEndian.Uint32(ad[33:37])
	if counter <= rec.counter {
		return "", http.StatusForbidden, errors.New("assertion counter did not advance")
	}
	pub, err := ecdsaFromSEC1(rec.pub)
	if err != nil {
		return "", http.StatusInternalServerError, errors.New("key record unreadable")
	}
	cdh := sha256.Sum256(KeyAttestationClientData(req.KeyHash, req.CNonce))
	nonce := sha256.Sum256(append(append([]byte{}, ad...), cdh[:]...))
	digest := sha256.Sum256(nonce[:])
	if !ecdsa.VerifyASN1(pub, digest[:], a.Signature) {
		return "", http.StatusForbidden, errors.New("assertion signature does not verify")
	}
	advanced, err := h.appKeys.advance(userID, rec.keyID, rec.counter, counter)
	if err != nil {
		return "", http.StatusInternalServerError, errors.New("key record unavailable")
	}
	if !advanced {
		return "", http.StatusConflict, errors.New("a concurrent assertion used this counter")
	}
	stmt, err := h.issuer.IssueKeyAttestation(req.KeyHash, req.CNonce, now)
	if err != nil {
		return "", http.StatusInternalServerError, errors.New("statement could not be signed")
	}
	return stmt, http.StatusOK, nil
}

func ecdsaFromSEC1(b []byte) (*ecdsa.PublicKey, error) {
	return ecdsa.ParseUncompressedPublicKey(elliptic.P256(), b)
}

// recordAppAttestKey keeps the key of an iOS enrolment that passed the
// strict checks (enforced or in the shadow verdict).
func (h *Handler) recordAppAttestKey(userID string, att Attestation, now time.Time) {
	if h.appKeys == nil {
		return
	}
	keyID, pub, err := appAttestKey(att)
	if err != nil {
		log.Printf("wia: app attest key: %v", err)
		return
	}
	if err := h.appKeys.Put(userID, keyID, pub, now); err != nil {
		log.Printf("wia: app attest key record: %v", err)
	}
}
