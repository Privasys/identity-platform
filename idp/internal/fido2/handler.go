// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

// Package fido2 implements FIDO2/WebAuthn registration and authentication
// for the Privasys IdP. The wallet connects here to register hardware-bound
// credentials and authenticate via biometric-gated signing.
//
// Wire format matches the enclave's Fido2Request/Fido2Response so the
// Privasys Wallet can speak to the IdP identically to how it speaks to
// an enclave.
package fido2

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"sync"
	"time"

	"github.com/Privasys/idp/internal/caller"
	"github.com/Privasys/idp/internal/oidc"
	"github.com/Privasys/idp/internal/recovery"
	"github.com/Privasys/idp/internal/store"
	"github.com/Privasys/idp/internal/walletsession"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"
	"github.com/go-webauthn/webauthn/webauthn"
)

// sessionRelayBindingDomain is the version-tagged domain separator that
// prefixes the SHA-256 input used as the WebAuthn challenge in the
// session-relay flow. See `buildSessionRelayClaims` for the matching
// recompute on /complete.
const sessionRelayBindingDomain = "privasys-session-relay/v1"

// computeSessionRelayBinding hashes the canonical input defined by §3.3 of
// the session-relay design. All inputs are accepted as base64url strings
// (sdk_pub, enc_pub, nonce, session_id) or hex strings (quote_hash) and
// decoded to their raw bytes before concatenation. session_id is base64url
// because that is the encoding the enclave manager's session-bootstrap
// endpoint emits on the wire.
func computeSessionRelayBinding(nonceB64, sdkPubB64, quoteHashHex, encPubB64, sessionIDB64 string) ([]byte, error) {
	nonce, err := decodeRawURLB64(nonceB64)
	if err != nil {
		return nil, fmt.Errorf("nonce: %w", err)
	}
	sdkPub, err := decodeRawURLB64(sdkPubB64)
	if err != nil {
		return nil, fmt.Errorf("sdk_pub: %w", err)
	}
	quoteHash, err := hex.DecodeString(quoteHashHex)
	if err != nil {
		return nil, fmt.Errorf("quote_hash: %w", err)
	}
	encPub, err := decodeRawURLB64(encPubB64)
	if err != nil {
		return nil, fmt.Errorf("enc_pub: %w", err)
	}
	sessionID, err := decodeRawURLB64(sessionIDB64)
	if err != nil {
		return nil, fmt.Errorf("session_id: %w", err)
	}
	h := sha256.New()
	h.Write([]byte(sessionRelayBindingDomain))
	h.Write(nonce)
	h.Write(sdkPub)
	h.Write(quoteHash)
	h.Write(encPub)
	h.Write(sessionID)
	return h.Sum(nil), nil
}

// Config for the FIDO2 handler.
type Config struct {
	RPID          string
	RPDisplayName string
	RPOrigins     []string
	DB            *store.DB
}

// Handler manages FIDO2 registration and authentication.
type Handler struct {
	// hasRole asks the role store (store.DB.HasRole).
	hasRole        func(userID, role string) (bool, error)
	webAuthn       *webauthn.WebAuthn
	db             *store.DB
	challenges     *challengeStore
	walletSessions *walletSessionStore
	signInClientOf func(sessionID string) string
	// onFirstCredential runs when a user_id gets its first passkey after
	// having none: a new account, or the end of a recovery (which removes
	// every passkey first). A pending account deletion is cancelled there.
	onFirstCredential func(userID string)
	// newAccounts limits new accounts per caller (SetNewAccountLimit).
	newAccounts *newAccountLimit
	// noServerPhrase stops this server making a recovery phrase at
	// registration (see SetNoServerPhrase).
	noServerPhrase bool
	vaultResults   *vaultResultStore
	vaultPending   *vaultPendingStore
	vaultBatches   *vaultBatchStore
	attrPending    *attrPendingStore
	// subjectFor names the subject a client sees for an account, so the
	// wallet can put it in the voucher the enclave asserts.
	subjectFor func(userID, clientID string) string
	// deviceDigestOf and deviceDigestRequired check a device sign-in's
	// display digest (SetDeviceDigest).
	deviceDigestOf       func(sessionID string) (string, bool)
	deviceDigestRequired bool
	// ownOrigins are privasys.id's own origins (the RP origins), for an
	// approval the sign-in frame asks for on a page's behalf.
	ownOrigins []string
	// pageApproval and pageInFlight hold such approvals to their page
	// (vault_approval_page.go).
	pageApproval *PageApprovalResolvers
	pageInFlight pageApprovals
}

// SetSubjectResolver wires the per-sector subject lookup.
func (h *Handler) SetSubjectResolver(f func(userID, clientID string) string) { h.subjectFor = f }

// sessionSubject is the subject the browser session's client sees, or "".
func (h *Handler) sessionSubject(userID, clientID string) string {
	if h.subjectFor == nil || clientID == "" {
		return ""
	}
	return h.subjectFor(userID, clientID)
}

// walletSessionStore is a tiny in-memory map of sessionToken → user_id with TTL.
// Issued by /fido2/*/complete and consumed by recovery management endpoints to
// avoid the wallet needing a full OIDC bearer token.
type walletSessionStore struct {
	mu       sync.Mutex
	sessions map[string]walletSessionEntry
}

type walletSessionEntry struct {
	userID string
	// credentialID is the passkey that opened the session, so revoking a
	// phone ends the sessions its passkeys opened.
	credentialID string
	expiresAt    time.Time
	// issuedAt is when the passkey ceremony opened the session, so an act
	// that needs a fresh confirmation can ask for a recent one.
	issuedAt time.Time
	// signIn marks the session of a sign-in (see package walletsession).
	signIn bool
	client string // what a sign-in is for (signInClient)
}

const (
	// walletSessionTTL is how long a session lives without use.
	walletSessionTTL = 30 * time.Minute
	// A session ends for good after this, whatever its use.
	walletSessionMax = 8 * time.Hour
	signInSessionMax = 10 * time.Minute
)

// until is when a session used now expires.
func (e walletSessionEntry) until(now time.Time) time.Time {
	end := e.issuedAt.Add(walletSessionMax)
	if e.signIn {
		end = e.issuedAt.Add(signInSessionMax)
	}
	if t := now.Add(walletSessionTTL); t.Before(end) {
		return t
	}
	return end
}

func newWalletSessionStore() *walletSessionStore {
	s := &walletSessionStore{sessions: make(map[string]walletSessionEntry)}
	go func() {
		for {
			time.Sleep(time.Minute)
			s.cleanup()
		}
	}()
	return s
}

// isSignInCeremony reports whether a ceremony signs the person in to a site.
func isSignInCeremony(begin *http.Request) bool {
	q := begin.URL.Query()
	return q.Get("session_id") != "" || q.Get("binding_challenge") != ""
}

// SetSignInClientResolver wires the lookup of the client a ceremony's
// session_id is for: a pending sign-in, or a session that gets a new approval.
// "" means that it is not known here (an app's own relay session).
func (h *Handler) SetSignInClientResolver(f func(sessionID string) string) { h.signInClientOf = f }

// clientOf is the client a ceremony is for, asked when the ceremony begins: the
// sign-in may be over when it completes.
func (h *Handler) clientOf(sessionID string) string {
	if sessionID == "" || h.signInClientOf == nil {
		return ""
	}
	return h.signInClientOf(sessionID)
}

// issue opens a session. client is the one a sign-in is for, when it is known.
func (s *walletSessionStore) issue(userID, credentialID string, signIn bool, client string) string {
	token := walletsession.Prefix + generateToken()
	s.mu.Lock()
	now := time.Now()
	e := walletSessionEntry{userID: userID, credentialID: credentialID, issuedAt: now, signIn: signIn, client: client}
	e.expiresAt = e.until(now)
	s.sessions[token] = e
	s.mu.Unlock()
	return token
}

// Resolve returns the user_id for a sessionToken, sliding the TTL on success.
func (s *walletSessionStore) Resolve(token string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.sessions[token]
	if !ok || time.Now().After(e.expiresAt) {
		delete(s.sessions, token)
		return "", false
	}
	e.expiresAt = e.until(time.Now())
	s.sessions[token] = e
	return e.userID, true
}

// isSignIn reports whether token is the session of a sign-in.
func (s *walletSessionStore) isSignIn(token string) bool {
	_, ok := s.signInClient(token)
	return ok
}

// signInClient reports whether token is the session of a sign-in, and to which
// client.
func (s *walletSessionStore) signInClient(token string) (client string, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e := s.sessions[token]
	return e.client, e.signIn
}

func (s *walletSessionStore) cleanup() {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	for k, v := range s.sessions {
		if now.After(v.expiresAt) {
			delete(s.sessions, k)
		}
	}
}

// endForCredentials ends every session a revoked passkey opened.
func (s *walletSessionStore) endForCredentials(credentialIDs []string) {
	gone := make(map[string]bool, len(credentialIDs))
	for _, id := range credentialIDs {
		gone[id] = true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, v := range s.sessions {
		if gone[v.credentialID] {
			delete(s.sessions, k)
		}
	}
}

// WalletSessionEnder returns a closure the recovery package calls after
// removing passkeys, so a revoked phone's open sessions end with them.
func (h *Handler) WalletSessionEnder() func([]string) {
	return h.walletSessions.endForCredentials
}

// SetOnFirstCredential sets the hook run when a user_id gets its first
// passkey (a new account, or the end of a recovery).
func (h *Handler) SetOnFirstCredential(f func(userID string)) { h.onFirstCredential = f }

// SetNoServerPhrase stops this server making a recovery phrase at
// registration for a client that does not make its own (clientPhrase): a
// phrase this server makes is one it could open the holder's backup with. Set
// with the recovery handler's plaintext refusal, once the wallet that makes its
// own phrase and sends only its hash is the enforced minimum.
func (h *Handler) SetNoServerPhrase(no bool) { h.noServerPhrase = no }

// mintsPhraseAtRegistration says whether a registration is given a recovery
// phrase this server makes: only an account's first passkey, only for a client
// that does not make its own, and never once SetNoServerPhrase is set.
func mintsPhraseAtRegistration(priorCredentials int, countErr error, clientPhrase, noServerPhrase bool) bool {
	return priorCredentials == 0 && countErr == nil && !clientPhrase && !noServerPhrase
}

// FreshSession returns the account behind a wallet session opened by a
// passkey ceremony less than maxAge ago (user verification is required at
// every ceremony), for acts that need a fresh confirmation.
func (h *Handler) FreshSession(token string, maxAge time.Duration) (string, bool) {
	h.walletSessions.mu.Lock()
	defer h.walletSessions.mu.Unlock()
	e, ok := h.walletSessions.sessions[token]
	if !ok || time.Now().After(e.expiresAt) || time.Since(e.issuedAt) > maxAge {
		return "", false
	}
	return e.userID, true
}

// SessionCredential returns the passkey behind a wallet session, "" when the
// token is not a live wallet session.
func (h *Handler) SessionCredential(token string) string {
	h.walletSessions.mu.Lock()
	defer h.walletSessions.mu.Unlock()
	if e, ok := h.walletSessions.sessions[token]; ok && time.Now().Before(e.expiresAt) {
		return e.credentialID
	}
	return ""
}

// GuardSignInSessions applies walletsession.Guard to every route of next.
func (h *Handler) GuardSignInSessions(next http.Handler) http.Handler {
	return walletsession.Guard(next, h.walletSessions.signInClient)
}

// OwnWalletSessionResolver is WalletSessionResolver without the sessions of
// sign-ins.
func (h *Handler) OwnWalletSessionResolver() func(string) (string, bool) {
	return func(token string) (string, bool) {
		if h.walletSessions.isSignIn(token) {
			return "", false
		}
		return h.walletSessions.Resolve(token)
	}
}

// WalletSessionResolver returns a closure usable by the recovery package.
func (h *Handler) WalletSessionResolver() func(string) (string, bool) {
	return h.walletSessions.Resolve
}

// NewHandler creates a FIDO2 handler with the given configuration.
func NewHandler(cfg Config) (*Handler, error) {
	wconfig := &webauthn.Config{
		RPID:                  cfg.RPID,
		RPDisplayName:         cfg.RPDisplayName,
		RPOrigins:             cfg.RPOrigins,
		AttestationPreference: protocol.PreferDirectAttestation,
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			UserVerification:   protocol.VerificationRequired,
			ResidentKey:        protocol.ResidentKeyRequirementRequired,
			RequireResidentKey: protocol.ResidentKeyRequired(),
		},
	}

	w, err := webauthn.New(wconfig)
	if err != nil {
		return nil, fmt.Errorf("webauthn config: %w", err)
	}

	return &Handler{
		ownOrigins:     cfg.RPOrigins,
		webAuthn:       w,
		db:             cfg.DB,
		hasRole:        cfg.DB.HasRole,
		challenges:     newChallengeStore(),
		walletSessions: newWalletSessionStore(),
		vaultResults:   newVaultResultStore(),
		vaultPending:   newVaultPendingStore(),
		vaultBatches:   newVaultBatchStore(),
		attrPending:    newAttrPendingStore(),
	}, nil
}

// --- User adapter for go-webauthn ---

type idpUser struct {
	ID          []byte
	Name        string
	DisplayName string
	Credentials []webauthn.Credential
}

func (u *idpUser) WebAuthnID() []byte                         { return u.ID }
func (u *idpUser) WebAuthnName() string                       { return u.Name }
func (u *idpUser) WebAuthnDisplayName() string                { return u.DisplayName }
func (u *idpUser) WebAuthnCredentials() []webauthn.Credential { return u.Credentials }

// --- Challenge store ---

type challengeEntry struct {
	sessionData  *webauthn.SessionData
	user         *idpUser
	sessionID    string // OIDC authorization session ID
	signIn       bool   // isSignInCeremony
	client       string // clientOf
	discoverable bool   // true when authenticate/begin had no credentialId
	expiresAt    time.Time
	// clientPhrase is set when register/begin carried client_phrase=1: the
	// wallet makes the recovery phrase itself and registers only its hash, so
	// /complete must not mint one. Wallets before 1.4.28 omit it and get the
	// server-made phrase as before.
	clientPhrase bool
	// deviceTag is the phone the new passkey lives on (register/begin).
	deviceTag string
	// vaultApproval is set when this challenge is a vault promote step-up
	// (the vault promote-step-up design). On /complete the handler issues an operation-bound
	// access token from these values instead of a session token.
	vaultApproval *vaultApprovalMeta
	// vaultBatch is set when this challenge is a batch of vault operations
	// (vault_approval_batch.go). Only the batch /complete accepts it.
	vaultBatch *vaultBatchMeta
	// holderDeregister is set when this challenge is a platform admin's
	// removal of an account's holder keys (holder_deregister.go). Only its
	// /complete accepts it.
	holderDeregister *holderDeregisterMeta
}

// vaultApprovalMeta carries the operation-binding values fixed at begin time so
// /complete can mint the matching token. vaultOp is base64url(SHA-256(binding))
// and is also the WebAuthn challenge, so a verified assertion proves the user
// approved exactly this operation.
type vaultApprovalMeta struct {
	sub     string
	vaultOp string
	nonce   string
	iat     int64
	exp     int64
	// audience is the aud of the token /complete issues: the audience of
	// the vaults the operation goes to (vaultApprovalAudience).
	audience string
	// operation and handle are what was requested, as checked at begin time.
	// What /complete states about the approval (appOwnerClaim) follows them,
	// never anything sent with the answer.
	operation string
	handle    string
	// asked says what was requested and by whom, as the request's own log
	// line did, so the line that records its outcome says the same.
	asked string
	// holderID and holderHead are set on a holder approval: the binding's
	// approver is the holder, and the owner's phone answers with a proof
	// signed by its approval key (VaultApprovalHolderComplete), not with a
	// passkey assertion.
	holderID   string
	holderHead string
}

type challengeStore struct {
	mu         sync.Mutex
	challenges map[string]*challengeEntry
}

func newChallengeStore() *challengeStore {
	cs := &challengeStore{challenges: make(map[string]*challengeEntry)}
	go func() {
		for {
			time.Sleep(time.Minute)
			cs.cleanup()
		}
	}()
	return cs
}

func (cs *challengeStore) put(key string, entry *challengeEntry) {
	cs.mu.Lock()
	cs.challenges[key] = entry
	cs.mu.Unlock()
}

func (cs *challengeStore) pop(key string) (*challengeEntry, bool) {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	e, ok := cs.challenges[key]
	if !ok || time.Now().After(e.expiresAt) {
		delete(cs.challenges, key)
		return nil, false
	}
	delete(cs.challenges, key)
	return e, true
}

// popIf removes and returns the live entry under key only when match accepts
// it, so a caller can never consume a challenge of another kind.
func (cs *challengeStore) popIf(key string, match func(*challengeEntry) bool) (*challengeEntry, bool) {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	e, ok := cs.challenges[key]
	if !ok || time.Now().After(e.expiresAt) || !match(e) {
		return nil, false
	}
	delete(cs.challenges, key)
	return e, true
}

func (cs *challengeStore) cleanup() {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	now := time.Now()
	for k, v := range cs.challenges {
		if now.After(v.expiresAt) {
			delete(cs.challenges, k)
		}
	}
}

// --- Helpers ---

func writeJSON(w http.ResponseWriter, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

func errorJSON(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]string{"type": "error", "error": msg})
}

func generateUserID() string {
	b := make([]byte, 16)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func generateToken() string {
	b := make([]byte, 32)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// --- Registration ---

// BeginRegistration handles POST /fido2/register/begin?session_id=...
//
// Returns standard WebAuthn PublicKeyCredentialCreationOptions.
//
// Request body:
//
//	{"userName": "...", "userHandle": "..."}
//
// Response (standard CredentialCreation — go-webauthn native JSON):
//
//	{"publicKey": {"rp": {...}, "user": {...}, "challenge": "...", ...}}
func (h *Handler) BeginRegistration(w http.ResponseWriter, r *http.Request) {
	sessionID := r.URL.Query().Get("session_id")

	// Optional binding-challenge override for the session-relay flow.
	// See BeginAuthentication for the rationale.
	bindingChallengeStr := r.URL.Query().Get("binding_challenge")
	var bindingChallengeBytes []byte
	if bindingChallengeStr != "" {
		var err error
		bindingChallengeBytes, err = decodeRawURLB64(bindingChallengeStr)
		if err != nil || len(bindingChallengeBytes) != 32 {
			errorJSON(w, http.StatusBadRequest, "invalid binding_challenge")
			return
		}
	}
	if !h.checkDeviceDigest(w, sessionID, bindingChallengeBytes) {
		return
	}

	var req struct {
		UserName   string `json:"userName"`
		UserHandle string `json:"userHandle"`
		// DeviceTag names the phone this passkey will live on, as the wallet
		// derives it for this identity (see store/devices.go). Optional.
		DeviceTag string `json:"deviceTag"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		errorJSON(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if req.DeviceTag != "" && !store.ValidDeviceTag(req.DeviceTag) {
		errorJSON(w, http.StatusBadRequest, "invalid deviceTag")
		return
	}

	userID := req.UserHandle
	if userID == "" {
		userID = generateUserID()
	}
	if store.ReservedAccountID(userID) {
		errorJSON(w, http.StatusBadRequest, "invalid userHandle")
		return
	}

	// Takeover gate: a caller-supplied userHandle pointing at an EXISTING
	// account is only accepted right after a completed recovery for that
	// account, or an enrolment of another phone of the same holder (status
	// 'enrol': granted by an existing phone, and it keeps their passkeys). Without this, anyone who learns a user_id (it appears in every
	// id_token an RP receives) could register their own credential on the
	// account — including credential-less accounts that still hold roles.
	// Brand-new user ids (no row yet) register freely, as before.
	var exists int
	if req.UserHandle != "" {
		if err := h.db.QueryRow(
			"SELECT COUNT(*) FROM users WHERE user_id = ?", userID,
		).Scan(&exists); err != nil {
			log.Printf("fido2/register/begin: existence check failed: %v", err)
			errorJSON(w, http.StatusInternalServerError, "database error")
			return
		}
	}
	// A new account: its id has one of the two forms new ids take
	// (ValidNewAccountID), and each caller starts only so many per hour.
	if exists == 0 {
		if req.UserHandle != "" && !ValidNewAccountID(req.UserHandle) {
			errorJSON(w, http.StatusBadRequest, "invalid userHandle")
			return
		}
		limit := h.newAccounts
		if limit == nil {
			limit = defaultNewAccounts
		}
		if !limit.allow(caller.Address(r)) {
			errorJSON(w, http.StatusTooManyRequests, "too many new accounts from this address; try again later")
			return
		}
	}
	if req.UserHandle != "" {
		if exists > 0 {
			var recovered int
			if err := h.db.QueryRow(
				`SELECT COUNT(*) FROM recovery_requests
				 WHERE user_id = ? AND status IN ('completed', 'enrol') AND expires_at > ?`,
				userID, time.Now(),
			).Scan(&recovered); err != nil {
				log.Printf("fido2/register/begin: recovery check failed: %v", err)
				errorJSON(w, http.StatusInternalServerError, "database error")
				return
			}
			if recovered == 0 {
				log.Printf("fido2/register/begin: refused registration for existing user %s… (no completed recovery)", userID[:min(8, len(userID))])
				errorJSON(w, http.StatusForbidden, "registration for an existing account requires account recovery")
				return
			}
			if full, err := h.db.DeviceLimitReached(userID, req.DeviceTag); err != nil {
				log.Printf("fido2/register/begin: device count failed: %v", err)
			} else if full {
				errorJSON(w, http.StatusConflict, "this account already has the maximum number of devices")
				return
			}
		}
	}

	// Ensure user exists in DB.
	_, err := h.db.Exec(`
		INSERT INTO users (user_id) VALUES (?)
		ON CONFLICT(user_id) DO UPDATE SET
			updated_at = CURRENT_TIMESTAMP
	`, userID)
	if err != nil {
		log.Printf("fido2/register/begin: user upsert failed: %v", err)
		errorJSON(w, http.StatusInternalServerError, "database error")
		return
	}

	existingCreds, err := h.loadCredentials(userID)
	if err != nil {
		log.Printf("fido2/register/begin: load credentials failed: %v", err)
	}

	user := &idpUser{
		ID:          []byte(userID),
		Name:        req.UserName,
		DisplayName: req.UserName,
		Credentials: existingCreds,
	}

	options, sessionData, err := h.webAuthn.BeginRegistration(user)
	if err != nil {
		log.Printf("fido2/register/begin: %v", err)
		errorJSON(w, http.StatusInternalServerError, "registration failed")
		return
	}

	if bindingChallengeBytes != nil {
		options.Response.Challenge = protocol.URLEncodedBase64(bindingChallengeBytes)
		sessionData.Challenge = bindingChallengeStr
	}

	challengeKey := sessionData.Challenge
	h.challenges.put(challengeKey, &challengeEntry{
		sessionData:  sessionData,
		user:         user,
		sessionID:    sessionID,
		signIn:       isSignInCeremony(r),
		client:       h.clientOf(sessionID),
		expiresAt:    time.Now().Add(5 * time.Minute),
		clientPhrase: r.URL.Query().Get("client_phrase") == "1",
		deviceTag:    req.DeviceTag,
	})

	// Return standard WebAuthn CredentialCreation options.
	writeJSON(w, options)
}

// CompleteRegistration handles POST /fido2/register/complete?challenge=...
//
// The request body is a standard WebAuthn AuthenticatorAttestationResponse.
// go-webauthn parses and verifies it directly from the request.
//
// Request body (standard WebAuthn):
//
//	{"id": "...", "rawId": "...", "type": "public-key",
//	 "response": {"clientDataJSON": "...", "attestationObject": "..."}}
//
// Response:
//
//	{"status": "ok", "sessionToken": "..."}
func (h *Handler) CompleteRegistration(
	codeStore *oidc.CodeStore,
	sessionStore *oidc.SessionStore,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		challenge := r.URL.Query().Get("challenge")
		if challenge == "" {
			errorJSON(w, http.StatusBadRequest, "missing challenge parameter")
			return
		}

		entry, ok := h.challenges.pop(challenge)
		if !ok || entry.vaultBatch != nil {
			errorJSON(w, http.StatusBadRequest, "challenge expired or not found")
			return
		}

		// Enforce session-relay binding before any side effect.
		if err := enforceSessionRelayBinding(r, challenge); err != nil {
			log.Printf("fido2/register/complete: %v", err)
			errorJSON(w, http.StatusBadRequest, "session-relay binding invalid")
			return
		}

		// Body is standard WebAuthn JSON — go-webauthn reads it directly.
		credential, err := h.webAuthn.FinishRegistration(entry.user, *entry.sessionData, r)
		if err != nil {
			log.Printf("fido2/register/complete: %v", err)
			errorJSON(w, http.StatusBadRequest, fmt.Sprintf("registration verification failed: %s", err))
			return
		}

		// Validate that the public key is parseable — go-webauthn with "none"
		// attestation does not parse the key during registration.
		if _, err := webauthncose.ParsePublicKey(credential.PublicKey); err != nil {
			log.Printf("fido2/register/complete: credential public key is not parseable (len=%d): %v",
				len(credential.PublicKey), err)
			errorJSON(w, http.StatusBadRequest, "registration failed: unsupported public key format")
			return
		}

		// Counted BEFORE the insert. Zero means either a brand-new account or
		// one whose credentials a recovery just revoked, and this registration
		// is what makes it reachable again.
		priorCredentials, credCountErr := h.db.CountCredentials(string(entry.user.ID))
		if credCountErr != nil {
			log.Printf("fido2/register/complete: count credentials: %v", credCountErr)
		}

		// Store credential in DB.
		credID := base64.RawURLEncoding.EncodeToString(credential.ID)
		pubKeyBytes := credential.PublicKey // raw COSE key bytes
		aaguid := hex.EncodeToString(credential.Authenticator.AAGUID)

		_, err = h.db.Exec(`
			INSERT INTO credentials (credential_id, user_id, public_key, aaguid, sign_count, attestation_type, device_tag)
			VALUES (?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(credential_id) DO UPDATE SET
				public_key = excluded.public_key,
				aaguid = excluded.aaguid,
				sign_count = excluded.sign_count,
				attestation_type = excluded.attestation_type
			WHERE credentials.user_id = excluded.user_id
		`, credID, string(entry.user.ID), pubKeyBytes, aaguid,
			credential.Authenticator.SignCount, credential.AttestationType, entry.deviceTag)
		if err != nil {
			log.Printf("fido2/register/complete: store credential: %v", err)
			errorJSON(w, http.StatusInternalServerError, "credential storage failed")
			return
		}

		userID := string(entry.user.ID)
		log.Printf("fido2: registered credential %s for user %s (aaguid: %s)",
			credID[:16]+"...", userID, aaguid)

		// Issue a wallet session token for management ops (recovery phrase, etc).
		sessionToken := h.walletSessions.issue(userID, credID, entry.signIn, entry.client)

		// The first credential on an account mints a recovery phrase, and this
		// is also where a recovery is finalised: the phrase that was used to get
		// here is retired now, not when the recovery completed, because until
		// this credential existed the holder still needed a way back in.
		//
		// Returned ONCE. A caller that reaches this and drops the response
		// leaves the holder with a phrase they have never seen, so the wallet
		// shows it before it does anything else with the result.
		//
		// A wallet that makes its own phrase (clientPhrase) gets none: it
		// registers the hash of the one it made, so the plaintext never
		// reaches this server, and a per-service identity (recovered by its
		// own key, not a phrase) is not given a phrase nobody will see.
		var recoveryPhrase string
		if priorCredentials == 0 && credCountErr == nil {
			if err := h.db.MarkRecoveryCodesUsed(userID); err != nil {
				log.Printf("fido2/register/complete: retire recovery codes: %v", err)
			}
			if h.onFirstCredential != nil {
				h.onFirstCredential(userID)
			}
		}
		if mintsPhraseAtRegistration(priorCredentials, credCountErr, entry.clientPhrase, h.noServerPhrase) {
			if phrase, err := recovery.GenerateRecoveryPhrase(); err == nil {
				if err := h.db.StoreRecoveryCodes(userID, []string{recovery.HashPhrase(phrase)}); err == nil {
					recoveryPhrase = phrase
				} else {
					log.Printf("fido2/register/complete: store recovery phrase: %v", err)
				}
			} else {
				log.Printf("fido2/register/complete: generate recovery phrase: %v", err)
			}
		}

		// Mark OIDC session complete (first-time users register, not authenticate).
		var subject string
		if entry.sessionID != "" {
			session, ok := sessionStore.Get(entry.sessionID)
			// A sign-in sent to the holder's phones issues nothing to another
			// identity, which ends it (oidc/notify.go).
			if ok {
				if err := sessionStore.MayComplete(entry.sessionID, userID); err != nil {
					errorJSON(w, http.StatusForbidden, err.Error())
					return
				}
			}
			if ok {
				relay := buildSessionRelayClaims(r)
				f5Session := armF5(sessionStore, r, entry.sessionID, credID)
				authCode := codeStore.Create(&oidc.AuthCode{
					AMR:         []string{"webauthn"},
					SessionID:   session.SessionID,
					ClientID:    session.ClientID,
					RedirectURI: session.RedirectURI,
					UserID:      userID,
					Scope:       session.Scope,
					Nonce:       session.Nonce,
					// The request's acr_values and NAMED attribute keys must
					// ride the code: token issue keeps a request-only (_id)
					// attribute only when it was named, so a code minted
					// without NamedAttributes silently drops a government
					// disclosure the wallet already minted (and the relying
					// party already paid for) when it patches in later.
					ACRValues:           session.ACRValues,
					NamedAttributes:     session.NamedAttributes,
					CodeChallenge:       session.CodeChallenge,
					CodeChallengeMethod: session.CodeChallengeMethod,
					FromFrame:           session.FromFrame,
					AuthTime:            time.Now(),
					SessionRelay:        relay,
					// Wallet class only when an enrolled wallet instance
					// asserted this session (WIA + holder-key PoP over
					// /session/assert-wallet). A WebAuthn ceremony alone
					// proves a passkey, not the wallet app — the previous
					// unconditional stamp let ANY browser passkey mint the
					// class and dodge wallet-exempt API fees.
					WalletVerified: session.WalletAsserted,
					F5Session:      f5Session,
				})
				sessionStore.Complete(entry.sessionID, userID, authCode)
				subject = h.sessionSubject(userID, session.ClientID)
			}
		}

		resp := map[string]interface{}{
			"status":       "ok",
			"sessionToken": sessionToken,
			"userId":       userID,
		}
		// The subject the session's client sees, for the voucher's sub.
		if subject != "" {
			resp["subject"] = subject
		}
		if recoveryPhrase != "" {
			resp["recoveryPhrase"] = recoveryPhrase
		}
		writeJSON(w, resp)
	}
}

// --- Authentication ---

// BeginAuthentication handles POST /fido2/authenticate/begin?session_id=...
//
// Returns standard WebAuthn PublicKeyCredentialRequestOptions.
//
// Request body:
//
//	{"credentialId": "..."}
//
// Response (standard CredentialAssertion — go-webauthn native JSON):
//
//	{"publicKey": {"challenge": "...", "rpId": "...", "allowCredentials": [...], ...}}
func (h *Handler) BeginAuthentication(w http.ResponseWriter, r *http.Request) {
	sessionID := r.URL.Query().Get("session_id")

	// Optional: when the client is using the session-relay flow it
	// pre-computes the WebAuthn challenge as a SHA-256 binding over
	// (nonce, sdk_pub, quote_hash, enc_pub, session_id) and supplies it
	// here as a base64url string. We override the random challenge that
	// go-webauthn would generate so the assertion is provably bound to
	// the relay parameters. The same value is recomputed and re-checked
	// on /complete.
	bindingChallengeStr := r.URL.Query().Get("binding_challenge")
	var bindingChallengeBytes []byte
	if bindingChallengeStr != "" {
		var err error
		bindingChallengeBytes, err = decodeRawURLB64(bindingChallengeStr)
		if err != nil || len(bindingChallengeBytes) != 32 {
			errorJSON(w, http.StatusBadRequest, "invalid binding_challenge")
			return
		}
	}
	if !h.checkDeviceDigest(w, sessionID, bindingChallengeBytes) {
		return
	}

	var req struct {
		CredentialID string `json:"credentialId"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		errorJSON(w, http.StatusBadRequest, "invalid request body")
		return
	}

	// Discoverable credential flow: when no credentialId is provided,
	// start a discoverable login so the browser offers all stored
	// passkeys for this RP.
	if req.CredentialID == "" {
		options, sessionData, err := h.webAuthn.BeginDiscoverableLogin()
		if err != nil {
			log.Printf("fido2/authenticate/begin (discoverable): %v", err)
			errorJSON(w, http.StatusInternalServerError, "authentication failed")
			return
		}

		if bindingChallengeBytes != nil {
			options.Response.Challenge = protocol.URLEncodedBase64(bindingChallengeBytes)
			sessionData.Challenge = bindingChallengeStr
		}

		challengeKey := sessionData.Challenge
		h.challenges.put(challengeKey, &challengeEntry{
			sessionData:  sessionData,
			user:         nil, // resolved during FinishDiscoverableLogin
			sessionID:    sessionID,
			signIn:       isSignInCeremony(r),
			client:       h.clientOf(sessionID),
			discoverable: true,
			expiresAt:    time.Now().Add(5 * time.Minute),
		})

		writeJSON(w, options)
		return
	}

	// Standard flow: look up user by credential ID.
	var userID string
	err := h.db.QueryRow(
		"SELECT user_id FROM credentials WHERE credential_id = ?",
		req.CredentialID,
	).Scan(&userID)
	if err != nil {
		errorJSON(w, http.StatusNotFound, "no credentials found for user")
		return
	}

	creds, err := h.loadCredentials(userID)
	if err != nil || len(creds) == 0 {
		errorJSON(w, http.StatusNotFound, "no credentials found for user")
		return
	}

	user := &idpUser{
		ID:          []byte(userID),
		Name:        userID,
		Credentials: creds,
	}

	options, sessionData, err := h.webAuthn.BeginLogin(user)
	if err != nil {
		log.Printf("fido2/authenticate/begin: %v", err)
		errorJSON(w, http.StatusInternalServerError, "authentication failed")
		return
	}

	if bindingChallengeBytes != nil {
		options.Response.Challenge = protocol.URLEncodedBase64(bindingChallengeBytes)
		sessionData.Challenge = bindingChallengeStr
	}

	challengeKey := sessionData.Challenge
	h.challenges.put(challengeKey, &challengeEntry{
		sessionData: sessionData,
		user:        user,
		sessionID:   sessionID,
		signIn:      isSignInCeremony(r),
		client:      h.clientOf(sessionID),
		expiresAt:   time.Now().Add(5 * time.Minute),
	})

	// Return standard WebAuthn CredentialAssertion.
	writeJSON(w, options)
}

// CompleteAuthentication handles POST /fido2/authenticate/complete?challenge=...
//
// The request body is a standard WebAuthn AuthenticatorAssertionResponse.
// go-webauthn parses and verifies it directly from the request.
//
// Request body (standard WebAuthn):
//
//	{"id": "...", "rawId": "...", "type": "public-key",
//	 "response": {"clientDataJSON": "...", "authenticatorData": "...", "signature": "..."}}
//
// Response:
//
//	{"status": "ok", "sessionToken": "..."}
func (h *Handler) CompleteAuthentication(
	codeStore *oidc.CodeStore,
	sessionStore *oidc.SessionStore,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		challenge := r.URL.Query().Get("challenge")
		if challenge == "" {
			errorJSON(w, http.StatusBadRequest, "missing challenge parameter")
			return
		}

		entry, ok := h.challenges.pop(challenge)
		if !ok || entry.vaultBatch != nil {
			errorJSON(w, http.StatusBadRequest, "challenge expired or not found")
			return
		}

		// Enforce session-relay binding before any side effect.
		if err := enforceSessionRelayBinding(r, challenge); err != nil {
			log.Printf("fido2/authenticate/complete: %v", err)
			errorJSON(w, http.StatusBadRequest, "session-relay binding invalid")
			return
		}

		var credential *webauthn.Credential
		var userID string

		if entry.discoverable {
			// Discoverable credential flow: resolve user from the assertion.
			handler := func(rawID, userHandle []byte) (webauthn.User, error) {
				credIDStr := base64.RawURLEncoding.EncodeToString(rawID)
				var uid string
				err := h.db.QueryRow(
					"SELECT user_id FROM credentials WHERE credential_id = ?",
					credIDStr,
				).Scan(&uid)
				if err != nil {
					return nil, fmt.Errorf("credential not found: %w", err)
				}
				creds, err := h.loadCredentials(uid)
				if err != nil || len(creds) == 0 {
					return nil, fmt.Errorf("no credentials for user")
				}
				return &idpUser{
					ID:          []byte(uid),
					Name:        uid,
					Credentials: creds,
				}, nil
			}

			cred, err := h.webAuthn.FinishDiscoverableLogin(handler, *entry.sessionData, r)
			if err != nil {
				log.Printf("fido2/authenticate/complete (discoverable): %v", err)
				errorJSON(w, http.StatusBadRequest, fmt.Sprintf("authentication verification failed: %s", err))
				return
			}
			credential = cred

			// Resolve user ID from the credential.
			credIDStr := base64.RawURLEncoding.EncodeToString(credential.ID)
			if err := h.db.QueryRow(
				"SELECT user_id FROM credentials WHERE credential_id = ?",
				credIDStr,
			).Scan(&userID); err != nil {
				log.Printf("fido2/authenticate/complete: user lookup failed: %v", err)
				errorJSON(w, http.StatusInternalServerError, "user lookup failed")
				return
			}
		} else {
			// Standard flow: user was resolved during BeginLogin.
			cred, err := h.webAuthn.FinishLogin(entry.user, *entry.sessionData, r)
			if err != nil {
				log.Printf("fido2/authenticate/complete: %v", err)
				errorJSON(w, http.StatusBadRequest, fmt.Sprintf("authentication verification failed: %s", err))
				return
			}
			credential = cred
			userID = string(entry.user.ID)
		}

		credID := base64.RawURLEncoding.EncodeToString(credential.ID)
		h.db.Exec("UPDATE credentials SET sign_count = ? WHERE credential_id = ?",
			credential.Authenticator.SignCount, credID)

		log.Printf("fido2: authenticated user %s… (credential %s...)", userID[:min(8, len(userID))], credID[:16])

		// A wallet that knows its device tag names the phone behind a passkey
		// written before tags existed; set once, never moved.
		if tag := r.URL.Query().Get("device_tag"); store.ValidDeviceTag(tag) {
			if err := h.db.TagCredential(userID, credID, tag); err != nil {
				log.Printf("fido2/authenticate/complete: tag credential: %v", err)
			}
		}

		sessionToken := h.walletSessions.issue(userID, credID, entry.signIn, entry.client)

		// Generate OIDC auth code and mark session complete.
		var subject string
		if entry.sessionID != "" {
			session, ok := sessionStore.Get(entry.sessionID)
			// A sign-in sent to the holder's phones issues nothing to another
			// identity, which ends it (oidc/notify.go).
			if ok {
				if err := sessionStore.MayComplete(entry.sessionID, userID); err != nil {
					errorJSON(w, http.StatusForbidden, err.Error())
					return
				}
			}
			if ok {
				relay := buildSessionRelayClaims(r)
				f5Session := armF5(sessionStore, r, entry.sessionID, credID)
				authCode := codeStore.Create(&oidc.AuthCode{
					AMR:         []string{"webauthn"},
					SessionID:   session.SessionID,
					ClientID:    session.ClientID,
					RedirectURI: session.RedirectURI,
					UserID:      userID,
					Scope:       session.Scope,
					Nonce:       session.Nonce,
					// acr_values + named keys must ride the code (see the
					// registration-path comment): without NamedAttributes the
					// token filter drops every request-only (_id) attribute
					// the wallet patches in, after the disclosure was minted
					// and paid for.
					ACRValues:           session.ACRValues,
					NamedAttributes:     session.NamedAttributes,
					CodeChallenge:       session.CodeChallenge,
					CodeChallengeMethod: session.CodeChallengeMethod,
					FromFrame:           session.FromFrame,
					AuthTime:            time.Now(),
					SessionRelay:        relay,
					// Wallet class only via the wallet's own assert (see the
					// registration-path comment): WebAuthn alone never
					// grants it.
					WalletVerified: session.WalletAsserted,
					F5Session:      f5Session,
				})
				sessionStore.Complete(entry.sessionID, userID, authCode)
				subject = h.sessionSubject(userID, session.ClientID)
			}
		}
		resp := map[string]interface{}{
			"status":       "ok",
			"sessionToken": sessionToken,
			"userId":       userID,
		}
		// The subject the session's client sees, for the voucher's sub.
		if subject != "" {
			resp["subject"] = subject
		}
		writeJSON(w, resp)
	}
}

// --- DB helpers ---

func (h *Handler) loadCredentials(userID string) ([]webauthn.Credential, error) {
	rows, err := h.db.Query(
		"SELECT credential_id, public_key, aaguid, sign_count FROM credentials WHERE user_id = ?",
		userID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var creds []webauthn.Credential
	for rows.Next() {
		var credIDStr, aaguidStr string
		var pubKeyBytes []byte
		var signCount uint32

		if err := rows.Scan(&credIDStr, &pubKeyBytes, &aaguidStr, &signCount); err != nil {
			continue
		}

		credID, _ := base64.RawURLEncoding.DecodeString(credIDStr)
		aaguid, _ := hex.DecodeString(aaguidStr)

		cred := webauthn.Credential{
			ID:              credID,
			PublicKey:       pubKeyBytes,
			AttestationType: "none",
			Authenticator: webauthn.Authenticator{
				AAGUID:    aaguid,
				SignCount: signCount,
			},
		}
		creds = append(creds, cred)
	}

	return creds, nil
}

// buildSessionRelayClaims extracts the optional browser→enclave session
// relay metadata from the request's URL query parameters and returns a
// claim map ready to embed into the AuthCode. Returns nil when no
// session_id is present (the canonical signal that this is not a
// session-relay flow).
//
// Callers MUST have already validated the binding challenge (see
// enforceSessionRelayBinding) before invoking this — the claims
// returned here carry `att_verified: true` which downstream relying
// parties trust as proof that the wallet attested the listed quote.
func buildSessionRelayClaims(r *http.Request) map[string]interface{} {
	q := r.URL.Query()
	sid := q.Get("session_id")
	if sid == "" {
		return nil
	}
	relay := map[string]interface{}{
		"att_verified": true,
		"session": map[string]interface{}{
			"id":           sid,
			"enc_pub":      q.Get("enc_pub"),
			"sdk_pub_bind": q.Get("sdk_pub"),
			"quote_hash":   q.Get("quote_hash"),
		},
	}
	if qh := q.Get("quote_hash"); qh != "" {
		relay["att_quote_hash"] = qh
	}
	if oids := q.Get("att_oids"); oids != "" {
		relay["att_oids"] = oids
	}
	return relay
}

// decodeRawURLB64 accepts both padded and unpadded URL-safe base64 input.
func decodeRawURLB64(s string) ([]byte, error) {
	// strip trailing '=' padding then use RawURLEncoding (which rejects padding)
	for len(s) > 0 && s[len(s)-1] == '=' {
		s = s[:len(s)-1]
	}
	return base64.RawURLEncoding.DecodeString(s)
}

// enforceSessionRelayBinding validates the session-relay flow on
// /fido2/.../complete: when `session_id` is present in the query, all
// the other binding inputs (`nonce`, `sdk_pub`, `enc_pub`,
// `quote_hash`) MUST also be present, the recomputed binding hash MUST
// match `expectedChallenge` (the challenge popped from the store, which
// is the one the WebAuthn assertion signed). If any check fails, an
// error is returned and the caller MUST reject the request.
//
// When `session_id` is absent (legacy non-relay flow) this is a no-op
// and returns nil.
func enforceSessionRelayBinding(r *http.Request, expectedChallenge string) error {
	q := r.URL.Query()
	sid := q.Get("session_id")
	if sid == "" {
		return nil
	}
	nonce := q.Get("nonce")
	sdkPub := q.Get("sdk_pub")
	encPub := q.Get("enc_pub")
	quoteHash := q.Get("quote_hash")
	if nonce == "" || sdkPub == "" || encPub == "" || quoteHash == "" {
		return fmt.Errorf("session-relay flow missing binding inputs")
	}
	expected, err := computeSessionRelayBinding(nonce, sdkPub, quoteHash, encPub, sid)
	if err != nil {
		return fmt.Errorf("recompute binding: %w", err)
	}
	got, err := decodeRawURLB64(expectedChallenge)
	if err != nil {
		return fmt.Errorf("decode challenge: %w", err)
	}
	if subtle.ConstantTimeCompare(expected, got) != 1 {
		return fmt.Errorf("session-relay binding mismatch")
	}
	return nil
}

// armF5 is called by a passkey ceremony that completes a sign-in. A wallet
// that will present (oidc/f5.go) says so with f5=1 on this very request, so
// the hold is set before the code exists and nothing can redeem it first. It
// returns the session id the code must wait on, or "".
func armF5(ss *oidc.SessionStore, r *http.Request, sessionID, credentialID string) string {
	if sessionID == "" || r.URL.Query().Get("f5") != "1" {
		return ""
	}
	if ss.ArmF5(sessionID, credentialID) {
		return sessionID
	}
	return ""
}

// WalletSessionEntry resolves a wallet session bearer to the account and the
// passkey whose ceremony opened it, for routes bound to one sign-in.
func (h *Handler) WalletSessionEntry() oidc.WalletSessionEntry {
	return func(token string) (string, string, bool) {
		h.walletSessions.mu.Lock()
		defer h.walletSessions.mu.Unlock()
		e, ok := h.walletSessions.sessions[token]
		if !ok || time.Now().After(e.expiresAt) {
			return "", "", false
		}
		return e.userID, e.credentialID, true
	}
}

// DeviceTagOf names the phone a passkey of the account lives on, "" if not
// known.
func (h *Handler) DeviceTagOf() oidc.DeviceTagOf {
	return func(userID, credentialID string) string {
		var tag string
		if err := h.db.QueryRow(`SELECT device_tag FROM credentials WHERE credential_id = ? AND user_id = ?`, credentialID, userID).Scan(&tag); err != nil {
			return ""
		}
		if !store.ValidDeviceTag(tag) {
			return ""
		}
		return tag
	}
}

// SetDeviceDigest wires the display digest of device sign-ins
// (oidc/device_display.go): of returns the binding challenge a device
// sign-in's ceremony must use; required refuses a ceremony that sends none.
func (h *Handler) SetDeviceDigest(of func(sessionID string) (string, bool), required bool) {
	h.deviceDigestOf, h.deviceDigestRequired = of, required
}

// checkDeviceDigest refuses a passkey ceremony for a device sign-in whose
// challenge does not commit to what the wallet showed: the code, the
// platform, where the request started and what it grants. A wallet that
// sends no binding challenge passes until the digest is required.
func (h *Handler) checkDeviceDigest(w http.ResponseWriter, sessionID string, binding []byte) bool {
	if sessionID == "" || h.deviceDigestOf == nil {
		return true
	}
	want, device := h.deviceDigestOf(sessionID)
	if !device {
		return true
	}
	if binding == nil {
		if h.deviceDigestRequired {
			errorJSON(w, http.StatusBadRequest, "this sign-in needs a wallet that shows the device code; update the wallet")
			return false
		}
		return true
	}
	wantBytes, err := decodeRawURLB64(want)
	if err != nil || subtle.ConstantTimeCompare(wantBytes, binding) != 1 {
		errorJSON(w, http.StatusBadRequest, "the sign-in request differs from what was shown")
		return false
	}
	return true
}
