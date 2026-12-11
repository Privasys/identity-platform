// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package sessions

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net/http"
	"strings"
	"time"

	"github.com/Privasys/idp/internal/tokens"
	"github.com/Privasys/idp/internal/walletsession"
	"github.com/fxamacker/cbor/v2"
)

// EncAuth is the wallet-signed silent-rebind voucher.
//
// Field tags use integer CBOR keys to keep the wire size minimal. The
// canonical encoding rules (definite length, sorted integer keys,
// shortest-form integers) are enforced by the cbor.CTAP2EncOptions
// preset that EncAuthEncode() uses.
type EncAuth struct {
	V   uint64 `cbor:"1,keyasint"`
	Sub string `cbor:"2,keyasint"`
	SID string `cbor:"3,keyasint"`
	// WorkloadDigest is CBOR key 4 (named `app_id` in the wire format /
	// crypto-contract §8.1). NOT the static OID 3.6 app-id; it is the
	// SHA-256 of the canonical workload OIDs (3.1/3.2/3.3/3.4), so it
	// moves with the OID 3.2 code hash. Integer key 4 is unchanged.
	WorkloadDigest []byte `cbor:"4,keyasint"`
	EncMeas        []byte `cbor:"5,keyasint"`  // SHA-256 of canonical platform OIDs
	EncPub         []byte `cbor:"6,keyasint"`  // P-256 SEC1 uncompressed (65 B)
	QuoteHash      []byte `cbor:"7,keyasint"`  // wallet attestation digest (crypto-contract §4.1)
	NotBefore      uint64 `cbor:"8,keyasint"`  // unix seconds
	NotAfter       uint64 `cbor:"9,keyasint"`  // unix seconds
	HwPub          []byte `cbor:"10,keyasint"` // P-256 SEC1 uncompressed (65 B)
}

// Envelope is the JSON transport for a stored voucher.
type Envelope struct {
	V       uint8  `json:"v"`
	Payload string `json:"payload"`           // base64url(canonical CBOR)
	HwSig   string `json:"hw_sig"`            // base64url(R||S, 64 B)
	IdpSig  string `json:"idp_sig,omitempty"` // base64url(R||S, 64 B); set after IdP co-signs
	// Bind is the statement that ties one use to one SDK key. It is made for
	// that use and never stored.
	Bind string `json:"bind,omitempty"`
}

// EncAuthCanonicalCBOR returns the canonical CBOR encoding of payload.
// Used for both signing (input) and verification.
func EncAuthCanonicalCBOR(p *EncAuth) ([]byte, error) {
	opts := cbor.CTAP2EncOptions()
	em, err := opts.EncMode()
	if err != nil {
		return nil, err
	}
	return em.Marshal(p)
}

// ErrAppNotOfClient refuses a voucher carrying a client's own subject for an
// app that client does not stand for.
var ErrAppNotOfClient = errors.New("this app is not registered for the session's client")

// errResolversNotWired is a deployment fault, never a voucher outcome: with
// no client registry behind the store there is no subject to name, and no
// voucher is accepted (this store never falls back to the account id).
var errResolversNotWired = errors.New("sessions: client registry resolvers not wired")

// ErrNotAPasskey refuses a voucher signed by a key that is none of the
// identity's passkeys.
var ErrNotAPasskey = errors.New("the voucher is not signed by one of this identity's passkeys")

// isPasskeyOf checks hwPub is one of the identity's passkeys.
func (s *Store) isPasskeyOf(userID string, hwPub []byte) error {
	if s.passkeysOf == nil {
		return errResolversNotWired
	}
	keys, err := s.passkeysOf(userID)
	if err != nil {
		return fmt.Errorf("passkeys: %w", err)
	}
	for _, k := range keys {
		if bytes.Equal(k, hwPub) {
			return nil
		}
	}
	return ErrNotAPasskey
}

// subjectForClient is the subject a client sees for an account: the account
// id in the shared sector, the client's own subject otherwise.
func (s *Store) subjectForClient(userID, clientID string, issuer *tokens.Issuer) (string, error) {
	if s.sectorOf == nil {
		return "", errResolversNotWired
	}
	return issuer.SubjectFor(userID, s.sectorOf(clientID)), nil
}

// ErrToolNeedsApp refuses a tool client's voucher step that names no app:
// its subject is the one the person has at that app.
var ErrToolNeedsApp = errors.New("this client reaches apps one at a time: app_id is required")

// ErrNoAppSubject refuses a tool client's voucher for an app with no single
// subject to give the person (claimed by more than one client).
var ErrNoAppSubject = errors.New("this app has no single subject for a tool to use")

// voucherSubject is the subject a session's voucher carries for an app, the
// one the enclave asserts as X-Privasys-Sub, and the client a relationship
// row for it belongs to. For a tool client it is the subject the app knows
// the person by (clients.Registry.AppSubjectSector); for any other client,
// the subject that client sees. tool reports which it was.
func (s *Store) voucherSubject(userID, clientID, appID string, issuer *tokens.Issuer) (subject, holderClient string, tool bool, err error) {
	if s.toolApp != nil {
		sector, holder, ok, err := s.toolApp(clientID, appID)
		if ok {
			if strings.TrimSpace(appID) == "" {
				return "", "", true, ErrToolNeedsApp
			}
			if err != nil {
				return "", "", true, fmt.Errorf("%w: %v", ErrNoAppSubject, err)
			}
			return issuer.SubjectFor(userID, sector), holder, true, nil
		}
	}
	sub, err := s.subjectForClient(userID, clientID, issuer)
	return sub, clientID, false, err
}

// appStandsFor reports whether the attested app is one the client stands for.
func (s *Store) appStandsFor(clientID, appID string) (bool, error) {
	if s.appsOf == nil {
		return false, errResolversNotWired
	}
	id := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(appID), "-", ""))
	if id == "" {
		return false, nil
	}
	for _, a := range s.appsOf(clientID) {
		if a == id {
			return true, nil
		}
	}
	return false, nil
}

// DecodeEncAuthPayload parses canonical CBOR back into EncAuth.
func DecodeEncAuthPayload(b []byte) (*EncAuth, error) {
	var p EncAuth
	if err := cbor.Unmarshal(b, &p); err != nil {
		return nil, fmt.Errorf("decode payload: %w", err)
	}
	return &p, nil
}

// VerifyES256Raw verifies a 64-byte R||S signature over msg using a
// P-256 public key in SEC1 uncompressed form (65 B starting with
// 0x04). Returns nil on success.
func VerifyES256Raw(pubSEC1, sig, msg []byte) error {
	if len(pubSEC1) != 65 || pubSEC1[0] != 0x04 {
		return errors.New("invalid SEC1 P-256 public key")
	}
	if len(sig) != 64 {
		return errors.New("signature must be 64 bytes (R||S)")
	}
	curve := elliptic.P256()
	x := new(big.Int).SetBytes(pubSEC1[1:33])
	y := new(big.Int).SetBytes(pubSEC1[33:65])
	if !curve.IsOnCurve(x, y) {
		return errors.New("public key not on curve")
	}
	pub := &ecdsa.PublicKey{Curve: curve, X: x, Y: y}
	r := new(big.Int).SetBytes(sig[:32])
	s := new(big.Int).SetBytes(sig[32:])
	digest := sha256.Sum256(msg)
	if !ecdsa.Verify(pub, digest[:], r, s) {
		return errors.New("signature verification failed")
	}
	return nil
}

// GetEncAuth returns the stored envelope for sid, or ErrNotFound.
// PutEncAuth verifies hw_sig, co-signs with the IdP key, and stores
// the resulting envelope on the session row.
//
// Caller must already have authenticated `userID` (e.g. via the
// wallet session token). PutEncAuth additionally checks that the
// payload's `Sub` matches `userID` and that `SID` matches an active
// session row owned by `userID`.
//
// appID is the attested app (OID 4.1) the wallet verified the voucher's
// enclave to be: reported by the holder's own authenticated wallet, never
// by the page. For a client with its own subjects it must be one of the
// apps that client stands for, or an app could claim another app's client
// id and be handed the identifier the person has at that other app.
func (s *Store) PutEncAuth(userID, appID string, payloadBytes, hwSig []byte, host string, issuer *tokens.Issuer) (*Envelope, error) {
	p, err := DecodeEncAuthPayload(payloadBytes)
	if err != nil {
		return nil, err
	}
	if p.V != 1 {
		return nil, fmt.Errorf("unsupported encauth version %d", p.V)
	}
	if len(p.HwPub) != 65 || p.HwPub[0] != 0x04 {
		return nil, errors.New("hw_pub must be P-256 SEC1 uncompressed")
	}
	if len(p.EncPub) != 65 || p.EncPub[0] != 0x04 {
		return nil, errors.New("enc_pub must be P-256 SEC1 uncompressed")
	}
	if len(p.WorkloadDigest) != 32 || len(p.EncMeas) != 32 || len(p.QuoteHash) != 32 {
		return nil, errors.New("hash fields must be 32 bytes")
	}
	if err := s.checkVoucherHolder(userID, appID, p.SID, p.Sub, p.NotBefore, p.NotAfter, p.HwPub, issuer); err != nil {
		return nil, err
	}

	// Verify the wallet signature over the canonical CBOR payload.
	if err := VerifyES256Raw(p.HwPub, hwSig, payloadBytes); err != nil {
		return nil, fmt.Errorf("hw_sig: %w", err)
	}

	// Co-sign over (payload || hw_sig).
	idpInput := make([]byte, 0, len(payloadBytes)+len(hwSig))
	idpInput = append(idpInput, payloadBytes...)
	idpInput = append(idpInput, hwSig...)
	idpSig, err := issuer.SignVoucher(idpInput)
	if err != nil {
		return nil, fmt.Errorf("idp_sig: %w", err)
	}

	env := &Envelope{
		V:       1,
		Payload: base64.RawURLEncoding.EncodeToString(payloadBytes),
		HwSig:   base64.RawURLEncoding.EncodeToString(hwSig),
		IdpSig:  base64.RawURLEncoding.EncodeToString(idpSig),
	}
	envBytes, err := json.Marshal(env)
	if err != nil {
		return nil, err
	}
	// Upsert keyed by (sid, workload_digest) so a session can hold one
	// voucher per enclave. p.WorkloadDigest is the SHA-256 of the target
	// enclave's workload OIDs; `host` is the unsigned selection hint the
	// browser SDK resumes by (the enclave re-verifies the workload digest at
	// consumption, so a wrong host fails closed). The DB column is still
	// named `app_id` for historical reasons; it holds the workload digest.
	if _, err := s.db.Exec(
		`INSERT INTO session_encauth (sid, app_id, host, blob) VALUES (?, ?, ?, ?)
		 ON CONFLICT(sid, app_id) DO UPDATE SET host = excluded.host, blob = excluded.blob, created_at = CURRENT_TIMESTAMP`,
		p.SID, p.WorkloadDigest, host, envBytes,
	); err != nil {
		return nil, fmt.Errorf("store encauth: %w", err)
	}
	return env, nil
}

// checkVoucherHolder is what every version of the voucher must satisfy about
// who holds it: its dates, a live session of this account, the subject that
// session's client sees, an app that client stands for, and a holder key that
// is one of this identity's own passkeys.
func (s *Store) checkVoucherHolder(userID, appID, sid, sub string, notBefore, notAfter uint64, hwPub []byte, issuer *tokens.Issuer) error {
	now := uint64(time.Now().Unix())
	if notAfter <= now {
		return errors.New("encauth already expired")
	}
	if notAfter < notBefore || notAfter-notBefore > 100*24*3600 {
		return errors.New("encauth window exceeds 100 days")
	}

	// Bind the voucher to a real session row owned by this user.
	sess, err := s.Get(sid)
	if err != nil {
		return fmt.Errorf("sid lookup: %w", err)
	}
	if sess.UserID != userID {
		return errors.New("sid does not belong to authenticated user")
	}
	// The voucher's subject is what the enclave asserts as X-Privasys-Sub,
	// so it must be the subject THIS session's client sees: the account id
	// in the shared sector, the client's own per-person subject otherwise.
	// Anything else would hand an app an identifier other apps share. The
	// wallet signed what the allocate step told it; this is the same
	// answer, computed again.
	// A tool client's voucher is for one app, in the subject that app knows
	// the person by: the app is the one this voucher's enclave attested as.
	want, _, tool, err := s.voucherSubject(userID, sess.ClientID, appID, issuer)
	if err != nil {
		return err
	}
	if sub != want {
		return errors.New("encauth sub is not the subject this session's client sees")
	}
	if want != userID && !tool {
		ok, err := s.appStandsFor(sess.ClientID, appID)
		if err != nil {
			return err
		}
		if !ok {
			return ErrAppNotOfClient
		}
	}
	if sess.RevokedAt != nil {
		return ErrRevoked
	}
	// The voucher is signed by the passkey of the identity it speaks for,
	// one of this identity's own at privasys.id: a key the IdP has never
	// seen for it proves nothing about the holder.
	return s.isPasskeyOf(userID, hwPub)
}

// workloadDigestFromEnvelope extracts the voucher's workload digest
// (payload field 4, named `app_id` on the wire) from a stored JSON
// envelope, for keying/migration.
func workloadDigestFromEnvelope(blob []byte) ([]byte, error) {
	env, err := decodeEnvelope(blob)
	if err != nil {
		return nil, err
	}
	payload, err := base64.RawURLEncoding.DecodeString(env.Payload)
	if err != nil {
		return nil, err
	}
	p, err := DecodeEncAuthPayload(payload)
	if err != nil {
		return nil, err
	}
	if len(p.WorkloadDigest) != 32 {
		return nil, errors.New("envelope workload_digest is not 32 bytes")
	}
	return p.WorkloadDigest, nil
}

func decodeEnvelope(blob []byte) (*Envelope, error) {
	var env Envelope
	if err := json.Unmarshal(blob, &env); err != nil {
		return nil, fmt.Errorf("decode envelope: %w", err)
	}
	return &env, nil
}

// GetEncAuth returns the stored envelope for sid, or ErrNotFound.
// Caller is expected to have already verified that the requester is
// allowed to read it (typically: the user owns the session, or it is
// being fetched anonymously by the SDK because the JWT claim already
// carries the binding context).
// Selection precedence: a non-empty `host` (the browser SDK's selector, since
// it can't compute the workload digest) picks that enclave's voucher; else a
// 32-byte workloadDigest picks by measurement; else the most-recently stored
// voucher (back-compat for single-voucher callers). (The `se.app_id` column
// holds the workload digest — name kept for schema back-compat.)
func (s *Store) GetEncAuth(sid string, workloadDigest []byte, host string) (*Envelope, error) {
	var blob []byte
	var err error
	switch {
	case host != "":
		err = s.db.QueryRow(
			`SELECT se.blob FROM session_encauth se
			   JOIN sessions s ON s.sid = se.sid
			  WHERE se.sid = ? AND se.host = ? AND s.revoked_at IS NULL
			  ORDER BY se.created_at DESC LIMIT 1`,
			sid, host).Scan(&blob)
	case len(workloadDigest) == 32:
		err = s.db.QueryRow(
			`SELECT se.blob FROM session_encauth se
			   JOIN sessions s ON s.sid = se.sid
			  WHERE se.sid = ? AND se.app_id = ? AND s.revoked_at IS NULL`,
			sid, workloadDigest).Scan(&blob)
	default:
		err = s.db.QueryRow(
			`SELECT se.blob FROM session_encauth se
			   JOIN sessions s ON s.sid = se.sid
			  WHERE se.sid = ? AND s.revoked_at IS NULL
			  ORDER BY se.created_at DESC LIMIT 1`,
			sid).Scan(&blob)
	}
	if err == nil && len(blob) > 0 {
		return decodeEnvelope(blob)
	}
	// Back-compat: fall back to the legacy single-voucher column when the
	// table has no row yet (only meaningful without a selector).
	if host == "" && len(workloadDigest) == 0 {
		if err := s.db.QueryRow(
			`SELECT COALESCE(encauth_blob, '') FROM sessions WHERE sid = ? AND revoked_at IS NULL`, sid,
		).Scan(&blob); err == nil && len(blob) > 0 {
			return decodeEnvelope(blob)
		}
	}
	return nil, ErrNotFound
}

// HandlePutEncAuth accepts a wallet-signed payload + hw_sig pair and
// stores the co-signed envelope.
//
//	PUT /sessions/{sid}/encauth
//	Authorization: Bearer wallet:<token> | Bearer <jwt>
//	Body: {"payload":"<base64url>", "hw_sig":"<base64url>"}
func (s *Store) HandlePutEncAuth(issuer *tokens.Issuer) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		userID, _, err := s.authBearer(r, issuer)
		if err != nil {
			httpUnauth(w, err.Error())
			return
		}
		sid := r.PathValue("sid")
		if sid == "" {
			httpErr(w, http.StatusBadRequest, "sid required")
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, voucherBodyLimit))
		if err != nil {
			httpErr(w, http.StatusBadRequest, "read body: "+err.Error())
			return
		}
		// AppID is the attested app (OID 4.1) the wallet verified.
		var req putVoucherRequest
		if err := json.Unmarshal(body, &req); err != nil {
			httpErr(w, http.StatusBadRequest, "invalid json")
			return
		}
		payload, err := base64.RawURLEncoding.DecodeString(req.Payload)
		if err != nil {
			httpErr(w, http.StatusBadRequest, "invalid payload b64")
			return
		}
		if req.V == 2 {
			s.putVoucherV2(w, r, userID, sid, payload, &req, issuer)
			return
		}
		hwSig, err := base64.RawURLEncoding.DecodeString(req.HwSig)
		if err != nil {
			httpErr(w, http.StatusBadRequest, "invalid hw_sig b64")
			return
		}
		// Path sid must match payload sid. We re-decode minimally just
		// for the comparison; full validation runs inside PutEncAuth.
		p, err := DecodeEncAuthPayload(payload)
		if err != nil {
			httpErr(w, http.StatusBadRequest, "invalid payload cbor: "+err.Error())
			return
		}
		if p.SID != sid {
			httpErr(w, http.StatusBadRequest, "payload sid mismatch")
			return
		}
		if sess, err := s.Get(sid); err == nil && !signedInTo(w, r, sess.ClientID) {
			return
		}
		env, err := s.PutEncAuth(userID, req.AppID, payload, hwSig, req.Host, issuer)
		if err != nil {
			log.Printf("sessions/encauth: voucher refused for sid %s on %s: %v", sid, req.Host, err)
			if errors.Is(err, ErrRevoked) {
				httpErr(w, http.StatusGone, err.Error())
				return
			}
			httpErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, env)
	}
}

// signedInTo answers 403 and returns false when the request is authenticated by
// the session of a sign-in to another client. Such a session approves apps for
// its own client only.
func signedInTo(w http.ResponseWriter, r *http.Request, clientID string) bool {
	c := walletsession.SignInClient(r.Context())
	if c == "" || c == clientID {
		return true
	}
	log.Printf("sessions/encauth: refused for client %q from a sign-in to %q", clientID, c)
	httpErr(w, http.StatusForbidden, "this sign-in is for another client")
	return false
}

// HandleGetEncAuth returns the stored envelope of the token's own session. A
// sign-in frame that knows HandleUseEncAuth does not call it, and it is
// removed when its log shows no use.
//
//	GET /sessions/{sid}/encauth
//	Authorization: Bearer <an access token of this session>
func (s *Store) HandleGetEncAuth(issuer *tokens.Issuer) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sess := s.ownSession(w, r, issuer)
		if sess == nil {
			return
		}
		log.Printf("sessions/encauth: old route used, client %s", sess.ClientID)
		// Optional selectors: ?host=<hostname> (the browser SDK's selector) or
		// ?app_id=<base64url 32B> (query-param name kept for wire back-compat;
		// the value is the workload digest); omitted returns the most-recent
		// (back-compat).
		host := r.URL.Query().Get("host")
		var workloadDigest []byte
		var err error
		if q := r.URL.Query().Get("app_id"); q != "" {
			workloadDigest, err = base64.RawURLEncoding.DecodeString(q)
			if err != nil || len(workloadDigest) != 32 {
				httpErr(w, http.StatusBadRequest, "invalid app_id selector")
				return
			}
		}
		env, err := s.GetEncAuth(sess.SID, workloadDigest, host)
		if err != nil {
			httpErr(w, http.StatusNotFound, "encauth not found")
			return
		}
		writeJSON(w, http.StatusOK, env)
	}
}

// PutEncAuthForSession is like PutEncAuth but pins to a server-chosen
// sid: the wallet does not need to know its sid ahead of time. userID is
// the authenticated account, never the voucher's own sub: for a client
// with its own subjects the two differ, and PutEncAuth checks the voucher
// names the subject that client sees.
func (s *Store) PutEncAuthForSession(userID, appID, sid string, payloadBytes, hwSig []byte, host string, issuer *tokens.Issuer) (*Envelope, error) {
	p, err := DecodeEncAuthPayload(payloadBytes)
	if err != nil {
		return nil, err
	}
	if p.SID != sid {
		return nil, errors.New("payload sid does not match session row")
	}
	return s.PutEncAuth(userID, appID, payloadBytes, hwSig, host, issuer)
}

// defaultEncAuthTTL is the lifetime of an EncAuth-anchored session
// row. 90 days, refreshed on every successful silent rebind via Touch.
const defaultEncAuthTTL = 90 * 24 * time.Hour

// HandlePostEncAuth lets the wallet upload an EncAuth without knowing
// its sid up-front. Two-call flow:
//
//  1. Wallet POSTs `{client_id}` → server returns `{sid}`.
//
//  2. Wallet builds and signs the canonical CBOR payload (with the
//     returned sid embedded), POSTs `{client_id, payload, hw_sig}` →
//     server verifies, co-signs, stores, returns `{sid, envelope}`.
//
//     POST /sessions/encauth
//     Authorization: Bearer wallet:<token> | Bearer <jwt>
func (s *Store) HandlePostEncAuth(issuer *tokens.Issuer) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		userID, _, err := s.authBearer(r, issuer)
		if err != nil {
			httpUnauth(w, err.Error())
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, voucherBodyLimit))
		if err != nil {
			httpErr(w, http.StatusBadRequest, "read body: "+err.Error())
			return
		}
		var req struct {
			ClientID string `json:"client_id"`
			DeviceID string `json:"device_id"`
			Payload  string `json:"payload"`
			HwSig    string `json:"hw_sig"`
			Host     string `json:"host"`
			// AppID is the attested app (OID 4.1) the wallet verified.
			AppID string `json:"app_id"`
			// V2 is a voucher v2 made in the same approval, for an enclave
			// that offers wire v3. It is stored beside the version 1 one.
			V2 *struct {
				Payload    string       `json:"payload"`
				HolderSigs []VoucherSig `json:"holder_sigs"`
			} `json:"v2"`
		}
		if err := json.Unmarshal(body, &req); err != nil {
			httpErr(w, http.StatusBadRequest, "invalid json")
			return
		}
		if req.ClientID == "" {
			httpErr(w, http.StatusBadRequest, "client_id required")
			return
		}
		if !signedInTo(w, r, req.ClientID) {
			return
		}
		sess, err := s.FindOrCreateForApp(userID, req.ClientID, req.DeviceID, defaultEncAuthTTL)
		if err != nil {
			httpErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		// The subject this client sees is what the wallet signs into the
		// voucher: it learns it here, from the IdP, never by guessing.
		// A tool client learns the subject of the app it is reaching, so the
		// wallet names the app here as well as on the voucher itself.
		subject, holderClient, _, err := s.voucherSubject(userID, req.ClientID, req.AppID, issuer)
		if errors.Is(err, ErrToolNeedsApp) || errors.Is(err, ErrNoAppSubject) {
			httpErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if err != nil {
			httpErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		// The relationship row: the one way from that subject back to the
		// account, written forward here (internal/sessions/holders.go). A
		// tool's subject at an app belongs to that app's own client.
		if err := s.RecordHolder(subject, holderClient, userID); err != nil {
			log.Printf("sessions/encauth: record holder for %s: %v", holderClient, err)
		}
		out := map[string]any{"sid": sess.SID, "subject": subject}
		if req.Payload != "" && req.HwSig != "" {
			payload, perr := base64.RawURLEncoding.DecodeString(req.Payload)
			if perr != nil {
				httpErr(w, http.StatusBadRequest, "invalid payload b64")
				return
			}
			hwSig, herr := base64.RawURLEncoding.DecodeString(req.HwSig)
			if herr != nil {
				httpErr(w, http.StatusBadRequest, "invalid hw_sig b64")
				return
			}
			env, perr := s.PutEncAuthForSession(userID, req.AppID, sess.SID, payload, hwSig, req.Host, issuer)
			if perr != nil {
				// A refused voucher leaves the browser on an anonymous
				// session, which the holder sees as a sign-in that did not
				// take; the reason must be in this log, not only on the phone.
				log.Printf("sessions/encauth: voucher refused for client %s on %s: %v", req.ClientID, req.Host, perr)
				if errors.Is(perr, ErrRevoked) {
					httpErr(w, http.StatusGone, perr.Error())
					return
				}
				httpErr(w, http.StatusBadRequest, perr.Error())
				return
			}
			out["envelope"] = env
		}
		if req.V2 != nil {
			payload, perr := base64.RawURLEncoding.DecodeString(req.V2.Payload)
			if perr != nil {
				httpErr(w, http.StatusBadRequest, "invalid v2 payload b64")
				return
			}
			if psid, perr := voucherV2SID(payload); perr != nil || psid != sess.SID {
				httpErr(w, http.StatusBadRequest, "v2 payload sid does not match session row")
				return
			}
			env2, perr := s.PutEncAuthV2(userID, req.AppID, payload, req.V2.HolderSigs, req.Host, issuer)
			if perr != nil {
				log.Printf("sessions/encauth: voucher v2 refused for client %s on %s: %v", req.ClientID, req.Host, perr)
				if errors.Is(perr, ErrRevoked) {
					httpErr(w, http.StatusGone, perr.Error())
					return
				}
				httpErr(w, http.StatusBadRequest, perr.Error())
				return
			}
			out["envelope_v2"] = env2
		}
		writeJSON(w, http.StatusOK, out)
	}
}
