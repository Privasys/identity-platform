// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

// Package social implements OAuth2/OIDC federation with external identity
// providers (GitHub, Google, Microsoft, LinkedIn). It handles the
// redirect → callback → session-complete flow for social sign-in via
// the Privasys IdP.
package social

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/Privasys/idp/internal/attributes"
	"github.com/Privasys/idp/internal/oidc"
	"github.com/Privasys/idp/internal/site"
	"github.com/Privasys/idp/internal/store"
)

// Provider holds the OAuth2 configuration for a single external IdP.
type Provider struct {
	Name         string // e.g. "github"
	DisplayName  string // e.g. "GitHub"
	AuthURL      string // Authorization endpoint
	TokenURL     string // Token endpoint
	UserInfoURL  string // User info endpoint
	ClientID     string
	ClientSecret string
	Scopes       []string
	// PKCE indicates the provider's authorization server supports PKCE (S256),
	// which we then use on the upstream authorization-code leg. Confidential
	// providers that don't support it (e.g. LinkedIn) set PKCE=false and
	// authenticate with the client secret only; sending a code_verifier to such
	// a provider is rejected as invalid_client.
	PKCE bool
	// Credential, when set, authenticates the token exchange instead of
	// ClientSecret (a client's own registration: internal/federation).
	Credential func(ctx context.Context, form url.Values) error
	// VouchesEmail says this registration answers for the addresses it
	// returns, whatever the reply says: a customer's own registration on its
	// own tenant, where the directory is the customer's. Graph's "mail" through
	// a multi-tenant registration proves nothing, since any tenant's
	// administrator can set it to any address.
	VouchesEmail bool
}

// Providers maps provider names to their configuration.
type Providers struct {
	mu        sync.RWMutex
	providers map[string]*Provider
}

// NewProviders creates an empty provider registry.
func NewProviders() *Providers {
	return &Providers{providers: make(map[string]*Provider)}
}

// Register adds a provider. Only registers if client ID is non-empty.
func (p *Providers) Register(prov *Provider) {
	if prov.ClientID == "" {
		return
	}
	p.mu.Lock()
	p.providers[prov.Name] = prov
	p.mu.Unlock()
	log.Printf("social: registered provider %s", prov.Name)
}

// Get returns a provider by name.
func (p *Providers) Get(name string) (*Provider, bool) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	prov, ok := p.providers[name]
	return prov, ok
}

// List returns all registered provider names.
func (p *Providers) List() []string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	names := make([]string, 0, len(p.providers))
	for name := range p.providers {
		names = append(names, name)
	}
	return names
}

// --- State store (CSRF protection for OAuth2 callbacks) ---

type stateEntry struct {
	sessionID string // OIDC session_id to complete (web-SDK mode)
	provider  string // Which social provider
	verifier  string // PKCE code_verifier for the upstream token exchange
	// prov is the client's own registration when it has one, so the exchange
	// uses the registration the person was sent to.
	prov      *Provider
	expiresAt time.Time

	// Wallet-link mode (sessionID is empty). The wallet links a provider to
	// seed its local profile; there is no OIDC session. After the upstream
	// exchange the callback stashes the normalised attributes under a one-time
	// result code and 302-redirects to the wallet's custom-scheme redirectURI.
	walletMode  bool
	redirectURI string // wallet custom-scheme callback (allowlisted)
	nonce       string // wallet-supplied, echoed back for correlation
	challenge   string // wallet PKCE S256 challenge, verified at /wallet/link/result
}

type stateStore struct {
	mu     sync.Mutex
	states map[string]*stateEntry
}

func newStateStore() *stateStore {
	ss := &stateStore{states: make(map[string]*stateEntry)}
	go func() {
		for {
			time.Sleep(time.Minute)
			ss.cleanup()
		}
	}()
	return ss
}

func (ss *stateStore) create(sessionID, provider, verifier string) string {
	b := make([]byte, 16)
	rand.Read(b)
	state := hex.EncodeToString(b)

	ss.mu.Lock()
	ss.states[state] = &stateEntry{
		sessionID: sessionID,
		provider:  provider,
		verifier:  verifier,
		expiresAt: time.Now().Add(10 * time.Minute),
	}
	ss.mu.Unlock()
	return state
}

// setProvider records the registration a state was started with.
func (ss *stateStore) setProvider(state string, prov *Provider) {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	if e, ok := ss.states[state]; ok {
		e.prov = prov
	}
}

func (ss *stateStore) createWallet(provider, verifier, redirectURI, nonce, challenge string) string {
	b := make([]byte, 16)
	rand.Read(b)
	state := hex.EncodeToString(b)

	ss.mu.Lock()
	ss.states[state] = &stateEntry{
		provider:    provider,
		verifier:    verifier,
		expiresAt:   time.Now().Add(10 * time.Minute),
		walletMode:  true,
		redirectURI: redirectURI,
		nonce:       nonce,
		challenge:   challenge,
	}
	ss.mu.Unlock()
	return state
}

func (ss *stateStore) consume(state string) (*stateEntry, bool) {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	e, ok := ss.states[state]
	if !ok || time.Now().After(e.expiresAt) {
		delete(ss.states, state)
		return nil, false
	}
	delete(ss.states, state)
	return e, true
}

func (ss *stateStore) cleanup() {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	now := time.Now()
	for k, v := range ss.states {
		if now.After(v.expiresAt) {
			delete(ss.states, k)
		}
	}
}

// --- Wallet-link result store (one-time codes) ---

// linkResult holds the normalised attributes from a wallet-link flow, keyed by
// a one-time code. It is retrieved exactly once at /wallet/link/result, after
// the caller proves possession of the PKCE verifier bound at /wallet/link.
type linkResult struct {
	provider  string
	userID    string
	attrs     map[string]string
	verified  map[string]bool
	challenge string // wallet PKCE S256 challenge; verifier checked at retrieval
	expiresAt time.Time
	// The provider's raw material, handed to the wallet unchanged so the
	// Privasys Attribute Verifier can check it. This server does not judge
	// it: an ID token from OIDC providers, and for GitHub, which issues
	// none, the access token the verifier reads the account with.
	idToken     string
	accessToken string
}

type resultStore struct {
	mu      sync.Mutex
	results map[string]*linkResult
}

func newResultStore() *resultStore {
	rs := &resultStore{results: make(map[string]*linkResult)}
	go func() {
		for {
			time.Sleep(time.Minute)
			rs.cleanup()
		}
	}()
	return rs
}

func (rs *resultStore) create(res *linkResult) string {
	b := make([]byte, 32)
	rand.Read(b)
	code := hex.EncodeToString(b)
	res.expiresAt = time.Now().Add(5 * time.Minute)

	rs.mu.Lock()
	rs.results[code] = res
	rs.mu.Unlock()
	return code
}

func (rs *resultStore) consume(code string) (*linkResult, bool) {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	res, ok := rs.results[code]
	if !ok || time.Now().After(res.expiresAt) {
		delete(rs.results, code)
		return nil, false
	}
	delete(rs.results, code)
	return res, true
}

func (rs *resultStore) cleanup() {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	now := time.Now()
	for k, v := range rs.results {
		if now.After(v.expiresAt) {
			delete(rs.results, k)
		}
	}
}

// --- Handlers ---

// Handler manages social authentication flows.
type Handler struct {
	providers  *Providers
	states     *stateStore
	results    *resultStore
	codes      *oidc.CodeStore
	sessions   *oidc.SessionStore
	issuerURL  string
	httpClient *http.Client
	// clientPolicy names the providers a client's users may sign in with
	// (nil or empty: every configured one). Set from the client registry;
	// enforced on the start path and reflected by the listing, so the
	// sign-in gate shows only what is allowed and a page cannot widen it.
	clientPolicy func(clientID string) []string
	// federated gives a client's own registration for a provider, or nil when
	// it uses the platform's (internal/federation).
	federated func(clientID, provider string, base *Provider, own bool) (*Provider, error)
	// own lists the client's registrations offered as buttons of their own.
	own func(clientID string) []OwnRegistration
	// displayNames gives the provider names a client's gate should show.
	displayNames func(clientID string) map[string]string
	// icons gives the icon addresses a client's gate draws on its buttons.
	icons func(clientID string) map[string]string
}

// SetClientPolicy installs the per-client provider restriction.
func (h *Handler) SetClientPolicy(policy func(clientID string) []string) {
	h.clientPolicy = policy
}

// OwnRegistration is a client's own registration offered on the gate as a
// button of its own, next to the platform's: what the button says and shows.
type OwnRegistration struct {
	Provider    string `json:"provider"`
	DisplayName string `json:"display_name,omitempty"`
	IconURL     string `json:"icon,omitempty"`
}

// SetFederation installs the per-client upstream registrations. federated
// resolves a sign-in (own says the gate pressed the client's own button);
// displayNames and icons dress a provider's button when the client's
// registration replaces the platform's; own lists the buttons of their own.
func (h *Handler) SetFederation(federated func(clientID, provider string, base *Provider, own bool) (*Provider, error), displayNames, icons func(clientID string) map[string]string, own func(clientID string) []OwnRegistration) {
	h.federated, h.displayNames, h.icons, h.own = federated, displayNames, icons, own
}

// allowedFor reports whether a client's users may sign in with a provider.
// Without a policy, or with an empty list, every configured provider is
// allowed.
func (h *Handler) allowedFor(clientID, provider string) bool {
	if h.clientPolicy == nil || clientID == "" {
		return true
	}
	allowed := h.clientPolicy(clientID)
	if len(allowed) == 0 {
		return true
	}
	for _, p := range allowed {
		if p == provider {
			return true
		}
	}
	return false
}

// providersFor lists the configured providers a client's users may use,
// in the configured order.
func (h *Handler) providersFor(clientID string) []string {
	names := h.providers.List()
	if clientID == "" {
		return names
	}
	out := make([]string, 0, len(names))
	for _, n := range names {
		if h.allowedFor(clientID, n) {
			out = append(out, n)
		}
	}
	return out
}

// NewHandler creates a social auth handler.
func NewHandler(providers *Providers, codes *oidc.CodeStore, sessions *oidc.SessionStore, issuerURL string) *Handler {
	return &Handler{
		providers:  providers,
		states:     newStateStore(),
		results:    newResultStore(),
		codes:      codes,
		sessions:   sessions,
		issuerURL:  issuerURL,
		httpClient: &http.Client{Timeout: 10 * time.Second},
	}
}

// HandleRedirect initiates the OAuth2 flow by redirecting to the provider.
// GET /auth/social?provider=github&session_id=xxx
func (h *Handler) HandleRedirect(w http.ResponseWriter, r *http.Request) {
	providerName := r.URL.Query().Get("provider")
	sessionID := r.URL.Query().Get("session_id")

	if providerName == "" || sessionID == "" {
		http.Error(w, "provider and session_id required", http.StatusBadRequest)
		return
	}

	prov, ok := h.providers.Get(providerName)
	if !ok {
		http.Error(w, "unknown provider", http.StatusBadRequest)
		return
	}

	// Verify session exists.
	session, ok := h.sessions.Get(sessionID)
	if !ok {
		http.Error(w, "session not found or expired", http.StatusBadRequest)
		return
	}
	// The client's registration is the ceiling on which providers its
	// users may sign in with; the page's preference can only narrow it.
	if !h.allowedFor(session.ClientID, providerName) {
		http.Error(w, "this provider is not allowed for this client", http.StatusForbidden)
		return
	}

	// The client's own registration, when it has one, or when the gate
	// pressed the button for it (registration=own). A broken entry refuses
	// the sign-in: it never falls back to the platform's registration, which
	// the customer's policy may not allow.
	ownButton := r.URL.Query().Get("registration") == "own"
	if ownButton && h.federated == nil {
		http.Error(w, "this client has no registration of its own", http.StatusBadRequest)
		return
	}
	if h.federated != nil {
		own, err := h.federated(session.ClientID, providerName, prov, ownButton)
		if err != nil {
			log.Printf("social/%s: federation of %s: %v", providerName, session.ClientID, err)
			http.Error(w, "this client's sign-in is misconfigured", http.StatusBadGateway)
			return
		}
		if own != nil {
			prov = own
		}
	}

	// Build authorization URL.
	authURL, _ := url.Parse(prov.AuthURL)
	q := authURL.Query()
	q.Set("client_id", prov.ClientID)
	q.Set("redirect_uri", h.issuerURL+"/auth/social/callback")
	q.Set("response_type", "code")
	q.Set("scope", strings.Join(prov.Scopes, " "))
	// The provider shows its own account chooser on every sign-in, so the
	// person picks the account rather than being signed in with whichever
	// one the browser holds. The choice is the provider's own flow.
	if hasAccountChooser(providerName) {
		q.Set("prompt", "select_account")
	}

	// PKCE on the upstream leg when the provider supports it. Confidential
	// providers that don't (e.g. LinkedIn) authenticate with the client secret
	// only — sending a code_verifier there is rejected as invalid_client.
	var verifier string
	if prov.PKCE {
		var challenge string
		verifier, challenge = generatePKCE()
		q.Set("code_challenge", challenge)
		q.Set("code_challenge_method", "S256")
	}
	state := h.states.create(sessionID, providerName, verifier)
	h.states.setProvider(state, prov)
	q.Set("state", state)
	authURL.RawQuery = q.Encode()

	http.Redirect(w, r, authURL.String(), http.StatusFound)
}

// hasAccountChooser reports whether a provider honours prompt=select_account.
// LinkedIn has no account chooser.
func hasAccountChooser(provider string) bool {
	switch provider {
	case "google", "microsoft", "github":
		return true
	}
	return false
}

// HandleCallback processes the OAuth2 callback from the provider.
// GET /auth/social/callback?code=xxx&state=xxx
func (h *Handler) HandleCallback(w http.ResponseWriter, r *http.Request) {
	code := r.URL.Query().Get("code")
	state := r.URL.Query().Get("state")
	errParam := r.URL.Query().Get("error")

	if errParam != "" {
		h.callbackError(w, fmt.Sprintf("Provider error: %s", errParam))
		return
	}

	if code == "" || state == "" {
		h.callbackError(w, "Missing code or state parameter")
		return
	}

	// Validate CSRF state.
	entry, ok := h.states.consume(state)
	if !ok {
		h.callbackError(w, "Invalid or expired state — please try again")
		return
	}

	prov := entry.prov
	if prov == nil {
		prov, ok = h.providers.Get(entry.provider)
		if !ok {
			h.callbackError(w, "Unknown provider")
			return
		}
	}

	// Exchange code for access token (PKCE: send the verifier bound to state).
	exchanged, err := h.exchangeCode(prov, code, entry.verifier)
	if err != nil {
		log.Printf("social/%s: token exchange failed: %v", entry.provider, err)
		h.callbackError(w, "Authentication failed — could not exchange code")
		return
	}

	token := exchanged.AccessToken

	// Fetch raw user info from the provider.
	raw, err := h.fetchRawUserInfo(prov, token)
	if err != nil {
		log.Printf("social/%s: user info failed: %v", entry.provider, err)
		h.callbackError(w, "Authentication failed — could not fetch user info")
		return
	}

	accessToken := token // keep a reference for GitHub email fallback

	// Normalise raw claims using the shared canonical mappings.
	attrs, providerUID := attributes.NormalizeClaims(entry.provider, raw)

	// Build a stable user_id: "provider:provider_id"
	if providerUID == "" {
		log.Printf("social/%s: could not extract user ID from provider response", entry.provider)
		h.callbackError(w, "Authentication failed — could not identify user")
		return
	}
	userID := fmt.Sprintf("%s:%s", entry.provider, providerUID)
	if store.ReservedAccountID(userID) {
		log.Printf("social/%s: refused an account id with a reserved prefix", entry.provider)
		h.callbackError(w, "Authentication failed — could not identify user")
		return
	}

	// GitHub may return null for email when the user has a private
	// email. Fall back to the /user/emails endpoint.
	if attrs["email"] == "" && entry.provider == "github" {
		attrs["email"] = h.fetchGitHubPrimaryEmail(accessToken)
	}

	// Wallet-link mode: no OIDC session. Stash the normalised attributes (plus
	// per-attribute verification status) under a one-time result code and
	// 302-redirect back to the wallet's custom-scheme URI. The wallet redeems
	// the code at /wallet/link/result with its PKCE verifier.
	if entry.walletMode {
		res := &linkResult{
			provider:  entry.provider,
			userID:    userID,
			attrs:     attrs,
			verified:  providerVerified(entry.provider, raw),
			challenge: entry.challenge,
			idToken:   exchanged.IDToken,
		}
		if entry.provider == "github" {
			res.accessToken = accessToken
		}
		resultCode := h.results.create(res)
		sep := "?"
		if strings.Contains(entry.redirectURI, "?") {
			sep = "&"
		}
		redir := fmt.Sprintf("%s%scode=%s&nonce=%s", entry.redirectURI, sep,
			url.QueryEscape(resultCode), url.QueryEscape(entry.nonce))
		log.Printf("social/%s: wallet link complete (%d attrs), redirecting", entry.provider, len(attrs))
		http.Redirect(w, r, redir, http.StatusFound)
		return
	}

	emailVerified := prov.VouchesEmail || providerVerified(entry.provider, raw)["email"]
	if entry.provider == "microsoft" {
		if addr, ok := microsoftProvedEmail(exchanged.IDToken, providerUID); ok {
			attrs["email"], emailVerified = addr, true
		}
	}

	// Complete the OIDC session.
	session, ok := h.sessions.Get(entry.sessionID)
	if !ok {
		h.callbackError(w, "Session expired — please try again")
		return
	}

	// A session another ceremony already completed keeps the account and
	// attributes that ceremony gave it.
	if session.Authenticated {
		log.Printf("social/%s: session %s… is already signed in, refused", entry.provider, short(entry.sessionID))
		h.callbackError(w, "This sign-in is already complete.")
		return
	}

	authCode := h.codes.Create(&oidc.AuthCode{
		ClientID:            session.ClientID,
		RedirectURI:         session.RedirectURI,
		UserID:              userID,
		Scope:               session.Scope,
		Nonce:               session.Nonce,
		ACRValues:           session.ACRValues,
		CodeChallenge:       session.CodeChallenge,
		CodeChallengeMethod: session.CodeChallengeMethod,
		FromFrame:           session.FromFrame,
		// No AuthTime: the provider may have let the person through on a
		// session of any age, and this callback's time says nothing of it.
		Attributes:    attrs,
		EmailVerified: emailVerified,
		ProviderEmail: attrs["email"],
	})
	// The sign-in is done when the frame that opened this window says so
	// (oidc/provider_release.go).
	secret, ok := h.sessions.Hold(entry.sessionID, userID, authCode)
	if !ok {
		h.callbackError(w, "Session expired — please try again")
		return
	}

	log.Printf("social/%s: authenticated user %s… (session %s…, %d attrs, email proved %v)", entry.provider, short(strings.TrimPrefix(userID, entry.provider+":")), short(entry.sessionID), len(attrs), emailVerified)

	h.callbackSuccess(w, entry.sessionID, secret)
}

// short is the start of an id, enough to follow one sign-in in the log.
func short(id string) string { return id[:min(8, len(id))] }

// HandleProviders returns the list of configured social providers.
// GET /auth/social/providers?client_id=xxx (or ?session_id=xxx)
// Named for a client (directly, or through the OIDC session it opened), the
// list is the client's allowed providers; otherwise every configured one.
func (h *Handler) HandleProviders(w http.ResponseWriter, r *http.Request) {
	clientID := r.URL.Query().Get("client_id")
	if clientID == "" {
		if sid := r.URL.Query().Get("session_id"); sid != "" {
			if session, ok := h.sessions.Get(sid); ok {
				clientID = session.ClientID
			}
		}
	}
	names := h.providersFor(clientID)
	w.Header().Set("Content-Type", "application/json")
	out := map[string]interface{}{"providers": names}
	if h.displayNames != nil && clientID != "" {
		if dn := h.displayNames(clientID); len(dn) > 0 {
			out["display_names"] = dn
		}
	}
	if h.icons != nil && clientID != "" {
		if ic := h.icons(clientID); len(ic) > 0 {
			out["icons"] = ic
		}
	}
	if h.own != nil && clientID != "" {
		if own := h.own(clientID); len(own) > 0 {
			out["own"] = own
		}
	}
	json.NewEncoder(w).Encode(out)
}

// --- Wallet-link handlers ---

// allowedWalletSchemes is the set of custom URL schemes the wallet may use as
// its link callback (one per build stage, see the auth design "Custom URL Schemes").
// Restricting the redirect prevents an open redirect / token-leak to a
// malicious app.
var allowedWalletSchemes = []string{
	"privasys-wallet://",
	"privasys-wallet-dev://",
	"privasys-wallet-preview://",
}

func allowedWalletRedirect(uri string) bool {
	for _, s := range allowedWalletSchemes {
		if strings.HasPrefix(uri, s) {
			return true
		}
	}
	return false
}

// HandleWalletLink initiates a wallet profile-link flow (no OIDC session). The
// wallet opens this in the system browser; the IdP performs the upstream OAuth
// with its held secret and redirects the result back to the wallet.
// GET /wallet/link?provider=github&redirect_uri=privasys-wallet://link/callback
//
//	&nonce=xxx&code_challenge=yyy&code_challenge_method=S256
func (h *Handler) HandleWalletLink(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	providerName := q.Get("provider")
	redirectURI := q.Get("redirect_uri")
	nonce := q.Get("nonce")
	challenge := q.Get("code_challenge")
	challengeMethod := q.Get("code_challenge_method")

	if providerName == "" || redirectURI == "" || nonce == "" {
		http.Error(w, "provider, redirect_uri and nonce required", http.StatusBadRequest)
		return
	}
	if !allowedWalletRedirect(redirectURI) {
		http.Error(w, "redirect_uri scheme not allowed", http.StatusBadRequest)
		return
	}
	// PKCE is mandatory on the wallet leg too: it binds redemption of the
	// one-time result code to the wallet instance that started the flow, so a
	// hijacked deep link cannot redeem it.
	if challenge == "" {
		http.Error(w, "code_challenge is required (PKCE)", http.StatusBadRequest)
		return
	}
	if challengeMethod != "" && challengeMethod != "S256" {
		http.Error(w, "only S256 code_challenge_method is supported", http.StatusBadRequest)
		return
	}

	prov, ok := h.providers.Get(providerName)
	if !ok {
		http.Error(w, "unknown provider", http.StatusBadRequest)
		return
	}
	authURL, _ := url.Parse(prov.AuthURL)
	uq := authURL.Query()
	uq.Set("client_id", prov.ClientID)
	uq.Set("redirect_uri", h.issuerURL+"/auth/social/callback")
	uq.Set("response_type", "code")
	uq.Set("scope", strings.Join(prov.Scopes, " "))
	if hasAccountChooser(providerName) {
		uq.Set("prompt", "select_account")
	}
	// The wallet's holder commitment becomes the provider's OIDC nonce, so
	// the ID token the provider signs names the wallet that started this
	// sign-in. The Attribute Verifier refuses a token whose nonce does not
	// open to the importing wallet's key: a token copied from anywhere,
	// this server included, cannot be imported into another wallet. It is
	// a salted hash, fresh per import, so the provider learns nothing it
	// could link.
	if hc := q.Get("holder_commitment"); hc != "" {
		if !commitmentShape(hc) {
			http.Error(w, "holder_commitment must be 43 base64url characters", http.StatusBadRequest)
			return
		}
		uq.Set("nonce", hc)
	}

	// Upstream PKCE only when the provider supports it (see HandleRedirect).
	var verifier string
	if prov.PKCE {
		var upstreamChallenge string
		verifier, upstreamChallenge = generatePKCE()
		uq.Set("code_challenge", upstreamChallenge)
		uq.Set("code_challenge_method", "S256")
	}
	state := h.states.createWallet(providerName, verifier, redirectURI, nonce, challenge)
	uq.Set("state", state)
	authURL.RawQuery = uq.Encode()

	http.Redirect(w, r, authURL.String(), http.StatusFound)
}

// walletLinkAttr is one normalised attribute returned to the wallet.
type walletLinkAttr struct {
	Key      string `json:"key"`
	Value    string `json:"value"`
	Verified bool   `json:"verified"`
}

// HandleWalletLinkResult redeems a one-time result code for the normalised
// attributes from a wallet-link flow. The caller must present the PKCE verifier
// matching the challenge bound at /wallet/link.
// GET /wallet/link/result?code=xxx&code_verifier=yyy
func (h *Handler) HandleWalletLinkResult(w http.ResponseWriter, r *http.Request) {
	code := r.URL.Query().Get("code")
	verifier := r.URL.Query().Get("code_verifier")
	if code == "" || verifier == "" {
		http.Error(w, `{"error":"code and code_verifier required"}`, http.StatusBadRequest)
		return
	}

	res, ok := h.results.consume(code)
	if !ok {
		http.Error(w, `{"error":"invalid or expired code"}`, http.StatusBadRequest)
		return
	}
	if !verifyChallenge(res.challenge, verifier) {
		http.Error(w, `{"error":"PKCE verification failed"}`, http.StatusBadRequest)
		return
	}

	attrs := make([]walletLinkAttr, 0, len(res.attrs))
	for k, v := range res.attrs {
		if v == "" {
			continue
		}
		attrs = append(attrs, walletLinkAttr{Key: k, Value: v, Verified: res.verified[k]})
	}

	out := map[string]interface{}{
		"provider":   res.provider,
		"sub":        res.userID,
		"attributes": attrs,
	}
	if res.idToken != "" {
		out["id_token"] = res.idToken
	}
	if res.accessToken != "" {
		out["access_token"] = res.accessToken
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(out)
}

// commitmentShape accepts an unpadded base64url SHA-256: 43 characters.
func commitmentShape(s string) bool {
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

// microsoftProvedEmail reads Entra's xms_edov claim: the address in this ID
// token is on a domain its tenant has verified. Graph has no such statement, and any tenant's
// administrator can set a user's "mail", so this is the only proof Microsoft
// gives. The address comes from the token, since the claim is about that one.
//
// The token arrived directly from the token endpoint over TLS, which OIDC Core
// 3.1.3.7 accepts in place of checking its signature. Its "oid" must name the
// person Graph just named; a token without one does not count.
func microsoftProvedEmail(idToken, graphID string) (string, bool) {
	parts := strings.Split(idToken, ".")
	if len(parts) != 3 {
		return "", false
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", false
	}
	var claims map[string]interface{}
	if err := json.Unmarshal(raw, &claims); err != nil {
		return "", false
	}
	if oid, _ := claims["oid"].(string); oid == "" || microsoftIDForm(oid) != microsoftIDForm(graphID) {
		return "", false
	}
	proved := false
	switch v := claims["xms_edov"].(type) {
	case bool:
		proved = v
	case float64:
		proved = v == 1
	case string:
		proved = v == "1" || strings.EqualFold(v, "true")
	}
	addr, _ := claims["email"].(string)
	return addr, proved && addr != ""
}

// microsoftIDForm compares the two spellings of one person: a personal account
// is "00000000-0000-0000-66f3-3332eca7ea81" in a token and "66f33332eca7ea81" in
// Graph. A work account is the same GUID in both.
func microsoftIDForm(id string) string {
	return strings.TrimLeft(strings.ToLower(strings.ReplaceAll(id, "-", "")), "0")
}

// providerVerified returns, per canonical attribute key, whether the provider's
// raw response marks it verified — mirrors the wallet's isProviderVerified using
// the shared referential's verificationClaims.
func providerVerified(provider string, raw map[string]interface{}) map[string]bool {
	out := map[string]bool{}
	prov, ok := attributes.Providers[provider]
	if !ok {
		return out
	}
	for canonicalKey, claimKey := range prov.VerificationClaims {
		if claimKey == "_always_verified" {
			out[canonicalKey] = true
			continue
		}
		switch v := raw[claimKey].(type) {
		case bool:
			out[canonicalKey] = v
		case string:
			out[canonicalKey] = v == "true"
		}
	}
	return out
}

// verifyChallenge checks a PKCE S256 challenge against its verifier.
func verifyChallenge(challenge, verifier string) bool {
	if challenge == "" || verifier == "" {
		return false
	}
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:]) == challenge
}

// --- OAuth2 helpers ---

// generatePKCE returns a fresh PKCE code_verifier and its S256 code_challenge
// (RFC 7636). The verifier is 43 base64url chars (32 random bytes); the
// challenge is base64url(SHA-256(verifier)), unpadded.
func generatePKCE() (verifier, challenge string) {
	b := make([]byte, 32)
	rand.Read(b)
	verifier = base64.RawURLEncoding.EncodeToString(b)
	sum := sha256.Sum256([]byte(verifier))
	challenge = base64.RawURLEncoding.EncodeToString(sum[:])
	return
}

type tokenResponse struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	IDToken     string `json:"id_token"`
}

func (h *Handler) exchangeCode(prov *Provider, code, verifier string) (*tokenResponse, error) {
	data := url.Values{
		"client_id":    {prov.ClientID},
		"code":         {code},
		"redirect_uri": {h.issuerURL + "/auth/social/callback"},
		"grant_type":   {"authorization_code"},
	}
	if prov.Credential != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		if err := prov.Credential(ctx, data); err != nil {
			return nil, fmt.Errorf("credential: %w", err)
		}
	} else {
		data.Set("client_secret", prov.ClientSecret)
	}
	// Only PKCE providers get a code_verifier; LinkedIn (confidential, no PKCE)
	// rejects the request as invalid_client when one is present.
	if verifier != "" {
		data.Set("code_verifier", verifier)
	}

	req, _ := http.NewRequest("POST", prov.TokenURL, strings.NewReader(data.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := h.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("token request: %w", err)
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("token response %d: %s", resp.StatusCode, string(body))
	}

	var tok tokenResponse
	if err := json.Unmarshal(body, &tok); err != nil {
		return nil, fmt.Errorf("parse token response: %w", err)
	}

	if tok.AccessToken == "" {
		// GitHub returns access_token in form-encoded format sometimes
		vals, _ := url.ParseQuery(string(body))
		tok.AccessToken = vals.Get("access_token")
	}

	if tok.AccessToken == "" {
		return nil, fmt.Errorf("no access_token in response")
	}

	return &tok, nil
}

// fetchRawUserInfo calls the provider's UserInfo endpoint and returns the
// raw JSON object. Claim normalisation is handled by attributes.NormalizeClaims.
func (h *Handler) fetchRawUserInfo(prov *Provider, accessToken string) (map[string]interface{}, error) {
	req, _ := http.NewRequest("GET", prov.UserInfoURL, nil)
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Accept", "application/json")

	resp, err := h.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("userinfo request: %w", err)
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("userinfo response %d: %s", resp.StatusCode, string(body))
	}

	var raw map[string]interface{}
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, fmt.Errorf("parse userinfo: %w", err)
	}
	return raw, nil
}

// fetchGitHubPrimaryEmail calls GET https://api.github.com/user/emails
// and returns the primary verified email address, or "" if none found.
func (h *Handler) fetchGitHubPrimaryEmail(accessToken string) string {
	req, _ := http.NewRequest("GET", "https://api.github.com/user/emails", nil)
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Accept", "application/json")

	resp, err := h.httpClient.Do(req)
	if err != nil {
		log.Printf("social/github: /user/emails request failed: %v", err)
		return ""
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return ""
	}

	var emails []struct {
		Email    string `json:"email"`
		Primary  bool   `json:"primary"`
		Verified bool   `json:"verified"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&emails); err != nil {
		return ""
	}

	// Return the primary verified email.
	for _, e := range emails {
		if e.Primary && e.Verified {
			return e.Email
		}
	}
	// Fall back to any verified email.
	for _, e := range emails {
		if e.Verified {
			return e.Email
		}
	}
	return ""
}

// --- Callback HTML ---

// callbackPage is the popup a provider returns to, in the site's design
// (internal/site). __SCRIPT__ and __BODY__ are filled per answer.
var callbackPage = site.RenderString(`<!DOCTYPE html>
<html lang="en"><head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>Privasys ID</title>
<!--site:style-->
<style> main { flex: 1; width: 100%; padding: 0 1.5rem; } </style>
</head>
<body>
<main><div class="page">__BODY__</div></main>
<script nonce="__NONCE__">__SCRIPT__</script>
</body></html>`)

// writeCallbackPage answers with the callback page. Its one script is the one
// written here, and it goes nowhere: not in a cache, a referrer or a frame.
func writeCallbackPage(w http.ResponseWriter, status int, script, body string) {
	b := make([]byte, 16)
	rand.Read(b)
	nonce := base64.RawURLEncoding.EncodeToString(b)
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Security-Policy", "default-src 'none'; script-src 'nonce-"+nonce+"'; style-src 'self' 'unsafe-inline'; font-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
	w.WriteHeader(status)
	w.Write([]byte(strings.NewReplacer("__NONCE__", nonce, "__SCRIPT__", script, "__BODY__", body).Replace(callbackPage)))
}

// callbackSuccess hands the sign-in to the frame that opened this window. The
// frame is the opener, or a frame of the opener when the site draws the
// sign-in itself and opened the window for the frame. The browser delivers
// the secret to a page of this origin only, and the frame acts on it only for
// its own sign-in, then answers; without an answer nobody is signed in.
func (h *Handler) callbackSuccess(w http.ResponseWriter, sessionID, secret string) {
	writeCallbackPage(w, http.StatusOK, releaseScript(sessionID, secret),
		`<div id="wait"><h1>Signing in</h1></div>
<div id="done" hidden><h1>Signed in</h1><p class="lead">You can close this window.</p></div>
<div id="failed" hidden><h1>Sign-in did not finish</h1><p class="lead">You are not signed in. If you were signing in to a site, go back to it, reload the page and try again.</p><div class="actions"><button class="btn btn-outline" type="button" id="close">Close this window</button></div></div>`)
}

func (h *Handler) callbackError(w http.ResponseWriter, msg string) {
	// The message goes into a script as a JSON string (with < escaped, so it
	// cannot close the script) and into the page as escaped text.
	js, _ := json.Marshal(msg)
	writeCallbackPage(w, http.StatusBadRequest,
		`if (window.opener) { window.opener.postMessage({type:'privasys:social-error',error:`+string(js)+`}, '*'); }
document.getElementById('close').onclick = function () { window.close(); };`,
		`<h1>Sign-in did not finish</h1><p class="lead">`+html.EscapeString(msg)+`</p><div class="actions"><button class="btn btn-outline" type="button" id="close">Close this window</button></div>`)
}

// releaseScript is the callback page's script. sdk/test/vectors/provider-callback.js
// is its text for a fixed sign-in: the frame's browser test runs it.
func releaseScript(sessionID, secret string) string {
	msg, _ := json.Marshal(map[string]string{"type": "privasys:sign-in-release", "session": sessionID, "secret": secret})
	return `(function () {
var msg = ` + string(msg) + `, opener = window.opener, over = false;
document.getElementById('close').onclick = function () { window.close(); };
function end(ok) {
  if (over) return;
  over = true;
  if (opener) opener.postMessage(ok ? {type:'privasys:social-complete'} : {type:'privasys:social-error', error:'Sign-in did not finish'}, '*');
  document.getElementById(ok ? 'done' : 'failed').hidden = false;
  document.getElementById('wait').hidden = true;
  if (ok) window.close();
}
if (!opener) return end(false);
window.addEventListener('message', function (e) {
  if (e.origin === location.origin && e.data && e.data.type === 'privasys:sign-in-released' && e.data.session === msg.session) end(e.data.ok === true);
});
var to = [opener];
try { for (var i = 0; i < opener.length; i++) to.push(opener[i]); } catch (e) {}
to.forEach(function (f) { try { f.postMessage(msg, location.origin); } catch (e) {} });
setTimeout(function () { end(false); }, 10000);
})();`
}
