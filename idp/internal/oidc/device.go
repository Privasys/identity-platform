// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

// Device Authorization Grant (RFC 8628).
//
// This is the auth backbone for input-constrained and browserless clients:
// the Privasys CLI and AI agents. A `POST /device_authorization` mints a
// device_code (polled by the client) plus a user_code + verification_uri
// (surfaced to a human) and a wallet QR payload (scanned for the default,
// attestation-verified path). Approval reuses the exact wallet-relay
// machinery the browser SDK uses: the device request creates an AuthSession,
// the wallet completes it through the FIDO2 endpoints, and the device_code
// token grant (in oidc.go) consumes the resulting authorization code.
//
// Three front-ends on one mechanism:
//   - Wallet QR in the terminal (default): CLI renders qr_payload; wallet
//     scans, verifies attestation, FIDO2-signs; CLI polls /token.
//   - Agent brokers a human login: agent surfaces verification_uri +
//     user_code (or the QR) to its user, then polls /token.
//   - No wallet: human opens verification_uri and completes a passkey/social
//     sign-in there (verification page is separate front-end work).
package oidc

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/Privasys/idp/internal/attributes"
	"github.com/Privasys/idp/internal/caller"
	"github.com/Privasys/idp/internal/clients"
	"github.com/Privasys/idp/internal/tokens"
	"github.com/Privasys/idp/internal/voucher"
)

const (
	// deviceCodeTTL is how long a device_code / user_code remains valid.
	deviceCodeTTL = 10 * time.Minute
	// defaultDeviceInterval is the minimum seconds between client polls.
	defaultDeviceInterval = 5
	// userCodeAlphabet excludes vowels (no accidental words) and ambiguous
	// glyphs (0/O, 1/I) so a human can read and type the code reliably.
	userCodeAlphabet = "BCDFGHJKLMNPQRSTVWXZ23456789"
	// userCodeLen is the number of significant characters (rendered grouped
	// as XXXX-XXXX).
	userCodeLen = 8
	// maxAgentNameLen caps the optional requested-by hint shown on the
	// consent surface.
	maxAgentNameLen = 64
)

// DeviceAuth is a pending device authorization. It links the polled
// device_code and the human-facing user_code to the AuthSession that the
// wallet (or verification page) completes.
type DeviceAuth struct {
	DeviceCode string
	UserCode   string
	SessionID  string // AuthSession id in the shared SessionStore
	ClientID   string
	ClientName string // authoritative display name from the client registry
	// RequestedBy is an optional, caller-supplied hint naming the agent that
	// brokered the request (Mode B). It is shown to the user as an
	// UNVERIFIED "requested by" label and never conflated with ClientName.
	RequestedBy string
	Scope       string
	QRPayload   string // wallet universal link, echoed to the verification page
	CreatedAt   time.Time
	ExpiresAt   time.Time
	Interval    int

	mu           sync.Mutex
	lastPolledAt time.Time
	denied       bool
}

// touchPoll enforces the polling interval. It returns true when the caller
// polled faster than Interval since the previous poll (RFC 8628 slow_down).
//
// Two properties matter more than strictness, learned the hard way
// (2026-08-01: a CLI login sat on "Waiting for approval..." forever AFTER the
// wallet approved):
//   - Jitter tolerance: a client sleeping exactly Interval between polls
//     lands marginally early now and then (network jitter, transparent HTTP
//     retries). That must not count as misbehaviour.
//   - No punishment spiral: the old code escalated Interval by +5s AND moved
//     the anchor on every violation, so a fixed-interval client that was
//     early ONCE stayed "too fast" forever — and since this check runs before
//     the approval check, the client never saw its approval. A violation now
//     leaves the anchor and Interval untouched: the next on-schedule poll has
//     a double-length gap and passes. A genuinely tight loop still gets
//     slow_down on every poll, which is all the throttle needs to achieve.
func (d *DeviceAuth) touchPoll() (tooFast bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	now := time.Now()
	minGap := time.Duration(d.Interval)*time.Second - time.Second // 1s jitter tolerance
	if !d.lastPolledAt.IsZero() && now.Sub(d.lastPolledAt) < minGap {
		return true
	}
	d.lastPolledAt = now
	return false
}

// DeviceStore holds pending device authorizations in memory.
type DeviceStore struct {
	mu       sync.Mutex
	byDevice map[string]*DeviceAuth
	byUser   map[string]string // user_code -> device_code
}

// NewDeviceStore creates a device store with a background cleanup loop.
func NewDeviceStore() *DeviceStore {
	ds := &DeviceStore{
		byDevice: make(map[string]*DeviceAuth),
		byUser:   make(map[string]string),
	}
	go func() {
		for {
			time.Sleep(time.Minute)
			ds.cleanup()
		}
	}()
	return ds
}

// Create stores a device authorization.
func (ds *DeviceStore) Create(d *DeviceAuth) {
	ds.mu.Lock()
	ds.byDevice[d.DeviceCode] = d
	ds.byUser[d.UserCode] = d.DeviceCode
	ds.mu.Unlock()
}

// GetByDeviceCode looks up a non-expired device authorization by device_code.
func (ds *DeviceStore) GetByDeviceCode(code string) (*DeviceAuth, bool) {
	ds.mu.Lock()
	defer ds.mu.Unlock()
	d, ok := ds.byDevice[code]
	if !ok || time.Now().After(d.ExpiresAt) {
		return nil, false
	}
	return d, true
}

// GetByUserCode looks up a non-expired device authorization by user_code.
// The user_code is normalised (upper-cased, dashes/spaces stripped) so the
// verification page can accept whatever the human types.
func (ds *DeviceStore) GetByUserCode(userCode string) (*DeviceAuth, bool) {
	norm := normalizeUserCode(userCode)
	ds.mu.Lock()
	defer ds.mu.Unlock()
	dc, ok := ds.byUser[norm]
	if !ok {
		return nil, false
	}
	d, ok := ds.byDevice[dc]
	if !ok || time.Now().After(d.ExpiresAt) {
		return nil, false
	}
	return d, true
}

// Deny marks a device authorization as rejected by the user.
func (ds *DeviceStore) Deny(userCode string) bool {
	d, ok := ds.GetByUserCode(userCode)
	if !ok {
		return false
	}
	d.mu.Lock()
	d.denied = true
	d.mu.Unlock()
	return true
}

// Delete removes a device authorization (after tokens are issued).
func (ds *DeviceStore) Delete(deviceCode string) {
	ds.mu.Lock()
	defer ds.mu.Unlock()
	if d, ok := ds.byDevice[deviceCode]; ok {
		delete(ds.byUser, d.UserCode)
		delete(ds.byDevice, deviceCode)
	}
}

func (ds *DeviceStore) cleanup() {
	ds.mu.Lock()
	defer ds.mu.Unlock()
	now := time.Now()
	for code, d := range ds.byDevice {
		if now.After(d.ExpiresAt) {
			delete(ds.byUser, d.UserCode)
			delete(ds.byDevice, code)
		}
	}
}

// HandleDeviceAuthorization implements POST /device_authorization (RFC 8628).
//
// Request (application/x-www-form-urlencoded):
//
//	client_id              required
//	scope                  optional (e.g. "openid email profile offline_access")
//	code_challenge         required (PKCE S256 — the CLI proves possession at /token)
//	code_challenge_method  optional (defaults to S256)
//	agent_name             optional (Mode B: names the brokering agent, shown unverified)
//
// Response adds Privasys extensions to the standard fields:
//
//	device_code, user_code, verification_uri, verification_uri_complete,
//	expires_in, interval, plus qr_payload (wallet universal link) and
//	requested_attributes.
func HandleDeviceAuthorization(reg *clients.Registry, sessions *SessionStore, devices *DeviceStore, issuerURL string, minter *voucher.Minter) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			errorResponse(w, http.StatusBadRequest, "invalid_request", "Cannot parse form")
			return
		}

		clientID := r.FormValue("client_id")
		scope := r.FormValue("scope")
		codeChallenge := r.FormValue("code_challenge")
		codeChallengeMethod := r.FormValue("code_challenge_method")
		agentName := sanitizeAgentName(r.FormValue("agent_name"))

		// acr_values: same tier semantics as /authorize (gov-presence adds
		// the ceremonial holder_present attribute + its voucher below).
		acrValues, acrErr := validateACRValues(r.FormValue("acr_values"))
		if acrErr != nil {
			errorResponse(w, http.StatusBadRequest, "invalid_request", acrErr.Error())
			return
		}

		client, err := reg.Get(clientID)
		if err != nil {
			errorResponse(w, http.StatusBadRequest, "invalid_client", "Unknown client_id")
			return
		}
		// Only a client registered for the device grant starts one: a device
		// request under an app's client would get that app's tokens for
		// whoever approves it.
		if !deviceClients[clientID] {
			errorResponse(w, http.StatusBadRequest, "unauthorized_client", "This client may not use the device authorization grant")
			return
		}

		// PKCE is required: the device_code is bearer-ish until approval, so
		// the polling client must prove possession of the verifier at /token.
		if codeChallenge == "" {
			errorResponse(w, http.StatusBadRequest, "invalid_request", "code_challenge is required (PKCE)")
			return
		}
		if codeChallengeMethod == "" {
			codeChallengeMethod = "S256"
		}
		if codeChallengeMethod != "S256" {
			errorResponse(w, http.StatusBadRequest, "invalid_request", "Only S256 code_challenge_method is supported")
			return
		}

		// Per-attribute request path, same semantics as /authorize.
		namedAttributes := parseAttributesParam(r.FormValue("attributes"))

		now := time.Now()

		// Create the AuthSession the wallet (or verification page) completes.
		// No RedirectURI: the device flow delivers the code by polling, never
		// by browser redirect — so there are no redirect URIs to allowlist.
		sessionID := generateID()
		session := &AuthSession{
			SessionID:           sessionID,
			ClientID:            clientID,
			RedirectURI:         "",
			Scope:               scope,
			ACRValues:           acrValues,
			NamedAttributes:     namedAttributes,
			CodeChallenge:       codeChallenge,
			CodeChallengeMethod: codeChallengeMethod,
			CreatedAt:           now,
			ExpiresAt:           now.Add(deviceCodeTTL),
			Facts: RequestFacts{
				UserAgent: callerAgent(r),
				Address:   caller.Address(r),
				Device:    true,
				AgentName: agentName,
				// A device request approves no app.
				Sealed: &SealedRequest{Apps: []string{}},
			},
		}

		// Wallet QR payload — same shape as /authorize so the existing wallet
		// relay completes the session unchanged. appName carries the
		// authoritative client name (consent §11.2); requestedBy carries the
		// optional, unverified agent label.
		qrPayload := map[string]interface{}{
			"origin":    "privasys.id",
			"sessionId": sessionID,
			"rpId":      "privasys.id",
			"clientId":  clientID,
			"appName":   client.ClientName,
			"brokerUrl": client.RelayURLs()[0],
		}
		if agentName != "" {
			qrPayload["requestedBy"] = agentName
		}
		requested := requestedAttributes(scope, namedAttributes, client)
		reqs := attributeRequirements(scope, namedAttributes, client)
		requested, reqs = applyPresenceACR(acrValues, requested, reqs)
		if len(requested) > 0 {
			qrPayload["requestedAttributes"] = requested
			qrPayload["attributeRequirements"] = reqs
		}

		// Reserve the relying party's credits for any paid (gov) attributes and
		// carry the disclosure vouchers to the wallet in the same payload.
		vouchers, mintErr := mintDisclosureVouchers(r.Context(), minter, client, reqs,
			strings.TrimSpace(r.FormValue("billing_grant")))
		if mintErr == voucher.ErrInsufficient {
			errorResponse(w, http.StatusPaymentRequired, "insufficient_credits",
				"The relying party has insufficient credits for the requested attributes")
			return
		} else if mintErr != nil {
			errorResponse(w, http.StatusBadGateway, "voucher_error",
				"Could not reserve attribute credits")
			return
		}
		if len(vouchers) > 0 {
			qrPayload["disclosureVouchers"] = vouchers
		}
		session.RequestedKeys = requested
		session.Facts.Requirements, session.Facts.Vouchers = reqs, vouchers

		deviceCode := generateDeviceCode()
		userCode := generateUserCode()

		// What the wallet shows, and what its passkey challenge commits to.
		display := &DeviceDisplay{
			ClientName: client.ClientName,
			UserCode:   formatUserCode(userCode),
			Platform:   audienceFromScope(scope, "privasys-platform"),
			StartedIP:  session.Facts.Address,
			Access:     DeviceAccessPlatformAccount,
		}
		if err := display.check(); err != nil {
			errorResponse(w, http.StatusBadRequest, "invalid_request", err.Error())
			return
		}
		session.Facts.DeviceDisplay = display
		sessions.Create(session)

		qrJSON, _ := json.Marshal(qrPayload)
		universalLink := "https://privasys.id/scp?p=" + base64.RawURLEncoding.EncodeToString(qrJSON)
		devices.Create(&DeviceAuth{
			DeviceCode:  deviceCode,
			UserCode:    userCode,
			SessionID:   sessionID,
			ClientID:    clientID,
			ClientName:  client.ClientName,
			RequestedBy: agentName,
			Scope:       scope,
			QRPayload:   universalLink,
			CreatedAt:   now,
			ExpiresAt:   now.Add(deviceCodeTTL),
			Interval:    defaultDeviceInterval,
		})

		userCodeDisplay := formatUserCode(userCode)
		resp := map[string]interface{}{
			"device_code":               deviceCode,
			"user_code":                 userCodeDisplay,
			"verification_uri":          issuerURL + "/device",
			"verification_uri_complete": issuerURL + "/device?user_code=" + userCodeDisplay,
			"expires_in":                int(deviceCodeTTL.Seconds()),
			"interval":                  defaultDeviceInterval,
			"qr_payload":                universalLink,
		}
		if len(requested) > 0 {
			resp["requested_attributes"] = requested
			resp["attribute_requirements"] = reqs
		}

		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		json.NewEncoder(w).Encode(resp)
	}
}

// HandleDeviceLookup implements GET /device/lookup?user_code=XXXX for the
// verification page: it returns the consent details (authoritative client
// name, the unverified requested-by label, scope, wallet link) and the
// current approval status. Public (the user_code is the capability).
func HandleDeviceLookup(devices *DeviceStore, sessions *SessionStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		da, ok := devices.GetByUserCode(r.URL.Query().Get("user_code"))
		if !ok {
			errorResponse(w, http.StatusNotFound, "invalid_request", "Unknown or expired code")
			return
		}
		status := "pending"
		if da.mu.Lock(); da.denied {
			status = "denied"
		}
		da.mu.Unlock()
		if status == "pending" {
			if s, sok := sessions.Get(da.SessionID); sok && s.Authenticated {
				status = "approved"
			}
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		out := map[string]interface{}{
			"client_name":  da.ClientName,
			"requested_by": da.RequestedBy,
			"scope":        da.Scope,
			"qr_payload":   da.QRPayload,
			"status":       status,
		}
		// What the page shows before its approve button, as the wallet's
		// card does (device_display.go).
		if s, sok := sessions.Get(da.SessionID); sok && s.Facts.DeviceDisplay != nil {
			d := s.Facts.DeviceDisplay
			out["user_code"] = d.UserCode
			out["platform"] = d.Platform
			out["started_from"] = map[string]string{"ip": d.StartedIP}
			out["access"] = d.Access
		}
		json.NewEncoder(w).Encode(out)
	}
}

// HandleDeviceDeny implements POST /device/deny {user_code}. Lets the
// verification page reject a request so the polling client gets access_denied.
func HandleDeviceDeny(devices *DeviceStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			UserCode string `json:"user_code"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.UserCode == "" {
			req.UserCode = r.FormValue("user_code")
		}
		if !devices.Deny(req.UserCode) {
			errorResponse(w, http.StatusNotFound, "invalid_request", "Unknown or expired code")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{"status": "denied"})
	}
}

// HandleDeviceApprove implements POST /device/approve {user_code} with a
// Bearer access token. The verification page authenticates the user with the
// @privasys/auth SDK (wallet, passkey, or social — Modes B and C), then calls
// this to approve the pending device by completing its AuthSession with the
// authenticated user. This is the non-wallet-relay approval path; the
// wallet-QR path completes the session directly via the FIDO2 relay.
func HandleDeviceApprove(issuer *tokens.Issuer, devices *DeviceStore, sessions *SessionStore, codes *CodeStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		if len(auth) < 8 || auth[:7] != "Bearer " {
			w.Header().Set("WWW-Authenticate", "Bearer")
			errorResponse(w, http.StatusUnauthorized, "invalid_token", "Bearer token required")
			return
		}
		claims, err := issuer.VerifyPlatformAccessToken(auth[7:])
		if err != nil {
			errorResponse(w, http.StatusUnauthorized, "invalid_token", err.Error())
			return
		}
		sub, _ := claims["sub"].(string)
		if sub == "" {
			errorResponse(w, http.StatusUnauthorized, "invalid_token", "Missing sub claim")
			return
		}
		// Only a sign-in made just now, for this approval, approves a device:
		// never a platform token already in hand, which would otherwise turn
		// into a new, longer-lived device grant.
		iat, _ := claims["iat"].(float64)
		if age := deviceNow().Sub(time.Unix(int64(iat), 0)); iat == 0 || age > deviceApproveMaxAge || age < -time.Minute {
			errorResponse(w, http.StatusUnauthorized, "invalid_token", "Sign in again to approve this request")
			return
		}

		var req struct {
			UserCode string `json:"user_code"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.UserCode == "" {
			errorResponse(w, http.StatusBadRequest, "invalid_request", "user_code required")
			return
		}

		da, ok := devices.GetByUserCode(req.UserCode)
		if !ok {
			errorResponse(w, http.StatusNotFound, "invalid_request", "Unknown or expired code")
			return
		}
		session, ok := sessions.Get(da.SessionID)
		if !ok {
			errorResponse(w, http.StatusNotFound, "invalid_request", "Authorization expired")
			return
		}

		// The user_code is single-use: an approval or a refusal ends it.
		da.mu.Lock()
		denied := da.denied
		da.mu.Unlock()
		if denied || session.Authenticated {
			errorResponse(w, http.StatusConflict, "invalid_request", "This request was already answered")
			return
		}
		{
			// Carry whatever profile attributes the page's login put in the
			// access token, so the device's token is consistent with a wallet
			// approval.
			attrs := map[string]string{}
			for _, a := range attributes.All {
				if v, ok := claims[a.Key].(string); ok && v != "" {
					attrs[a.Key] = v
				}
			}
			authCode := codes.Create(&AuthCode{
				ClientID:            session.ClientID,
				UserID:              sub,
				Scope:               session.Scope,
				ACRValues:           session.ACRValues,
				NamedAttributes:     session.NamedAttributes,
				CodeChallenge:       session.CodeChallenge,
				CodeChallengeMethod: session.CodeChallengeMethod,
				FromFrame:           session.FromFrame,
				// No AuthTime: the page's token does not say when the person
				// proved who they are.
				Attributes: attrs,
			})
			if !sessions.CompleteIfPending(da.SessionID, sub, authCode) {
				errorResponse(w, http.StatusConflict, "invalid_request", "This request was already answered")
				return
			}
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{"status": "approved"})
	}
}

// --- code generation & formatting ---

func generateDeviceCode() string {
	b := make([]byte, 32)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func generateUserCode() string {
	out := make([]byte, userCodeLen)
	max := big.NewInt(int64(len(userCodeAlphabet)))
	for i := range out {
		n, _ := rand.Int(rand.Reader, max)
		out[i] = userCodeAlphabet[n.Int64()]
	}
	return string(out)
}

// formatUserCode renders the stored 8-char code grouped as XXXX-XXXX.
func formatUserCode(code string) string {
	if len(code) != userCodeLen {
		return code
	}
	return code[:4] + "-" + code[4:]
}

// normalizeUserCode upper-cases and strips dashes/spaces so the verification
// page accepts the code however the human types it.
func normalizeUserCode(s string) string {
	s = strings.ToUpper(strings.TrimSpace(s))
	s = strings.ReplaceAll(s, "-", "")
	s = strings.ReplaceAll(s, " ", "")
	return s
}

// sanitizeAgentName trims, strips control characters, and caps the length of
// the optional agent label so it is safe to render on the consent surface.
func sanitizeAgentName(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	var b strings.Builder
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			continue
		}
		b.WriteRune(r)
		if b.Len() >= maxAgentNameLen {
			break
		}
	}
	return b.String()
}
