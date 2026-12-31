// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

// Package clients manages OIDC client registrations.
package clients

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"

	"golang.org/x/crypto/bcrypt"

	"github.com/Privasys/idp/internal/adminauth"
	"github.com/Privasys/idp/internal/attributes"
	"github.com/Privasys/idp/internal/store"
	"github.com/Privasys/idp/internal/tokens"
)

// Client represents a registered OIDC client.
type Client struct {
	ClientID           string   `json:"client_id"`
	ClientName         string   `json:"client_name"`
	ClientSecret       string   `json:"client_secret,omitempty"` // only returned on registration
	RedirectURIs       []string `json:"redirect_uris"`
	Confidential       bool     `json:"confidential"`                  // true if client has a secret
	RequiredAttributes []string `json:"required_attributes,omitempty"` // per-app attribute whitelist; mandatory, and a ceiling on every request
	// Billable relying party: this client is the paying consumer of attributes.
	// At voucher mint, BillingAccountID (a management-service account UUID) is
	// charged and RPID is stamped into the voucher + disclosure audience.
	BillableRP       bool   `json:"billable_rp,omitempty"`
	BillingAccountID string `json:"billing_account_id,omitempty"`
	RPID             string `json:"rp_id,omitempty"`
	// Sector decides the "sub" this client sees (internal/tokens/subject.go).
	// It is the client's own id for every client: its own subject per
	// person, which no other client shares. Empty is the LEGACY shared mode,
	// the account id itself, kept only for Privasys's first-party clients
	// until their cross-app dependencies have moved to capabilities
	// (per-app subjects migration). It is never a name shared by clients.
	Sector string `json:"sector"`
	// SubjectRoot names the root the client's own subjects come from
	// (tokens/subject.go): "v1" the derivation root, kept by the clients
	// that had their own sector before the subject root existed; "v2" the
	// subject root, for every client given its own sector since (the gate,
	// GiveOwnSector). Meaningless for the shared sector.
	SubjectRoot string `json:"subject_root,omitempty"`
	// Platform marks a first-party control-plane client (the portal, the
	// CLI). Its tokens may be for the platform audience and carry the
	// account and its roles even when it has its own subjects, because the
	// platform is Privasys itself, not a relying party. Operator-set only.
	Platform bool `json:"platform,omitempty"`
	// Origin marks an origin client (origin.go): built from its id, never
	// stored, its page's origin its only one.
	Origin bool `json:"origin,omitempty"`
	// SocialProviders is the external identity providers this client's
	// users may sign in with (github, google, microsoft, linkedin), or
	// empty for every provider the identity provider is configured with.
	// Enforced on the social start path and reflected by the providers
	// listing, so the gate shows only these and a page cannot widen them.
	// Operator-set: a relying party that accepts one workplace identity
	// names it here, and the SDK's `providers` option stays a display
	// preference inside this ceiling.
	SocialProviders []string `json:"social_providers,omitempty"`
	// AllowedOrigins is the page origins allowed to run this client's sign-in,
	// beside the origins of its redirect URIs. A sign-in in the frame has no
	// redirect, so the page it was embedded in is what ties it to the client.
	AllowedOrigins []string `json:"allowed_origins,omitempty"`
	// AppOrigins is the page origins of the attested apps this client stands
	// for, as the control plane hosting each app reports them. They follow
	// the app: a new hostname or custom domain needs no change to the client.
	AppOrigins []string `json:"app_origins,omitempty"`
	// Relays is the relays the client's sign-ins may go through, or empty for
	// ours. Operator-set: a relay sees who signs in and when. Read it through
	// RelayURLs.
	Relays []string `json:"relays,omitempty"`
	// PrivacyPolicyURL is an https address, or empty. Operator-set.
	PrivacyPolicyURL string `json:"privacy_policy_url,omitempty"`
}

// NormaliseOrigin reduces a URL to its origin, lowercase. It returns "" for
// anything that cannot be a page origin a client registers: not https, except
// plain http on this machine for development.
func NormaliseOrigin(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" || u.User != nil {
		return ""
	}
	scheme, host := strings.ToLower(u.Scheme), strings.ToLower(u.Host)
	switch scheme {
	case "https":
	case "http":
		if name := strings.ToLower(u.Hostname()); name != "localhost" && name != "127.0.0.1" {
			return ""
		}
	default:
		return ""
	}
	return scheme + "://" + host
}

// AcceptsOrigin says whether a page on this origin may run the client's sign-in.
func (c *Client) AcceptsOrigin(origin string) bool {
	want := NormaliseOrigin(origin)
	if want == "" {
		return false
	}
	for _, list := range [][]string{c.AllowedOrigins, c.AppOrigins, c.RedirectURIs} {
		for _, u := range list {
			if NormaliseOrigin(u) == want {
				return true
			}
		}
	}
	return false
}

// ValidRedirectURI checks if the given URI is in the client's registered redirect URIs.
func (c *Client) ValidRedirectURI(uri string) bool {
	for _, u := range c.RedirectURIs {
		if u == uri {
			return true
		}
	}
	return false
}

// Registry manages OIDC client registrations backed by SQLite.
type Registry struct {
	db *store.DB
	// subjectRootLoaded: the issuer has a subject root, so a client may be
	// given its own sector (on it). Without one the gate refuses.
	subjectRootLoaded bool
	// consents and subjectFor: see SetConsentMover.
	consents   ConsentMover
	subjectFor func(userID, sector string) string
}

// SetSubjectRootLoaded tells the registry whether the issuer loaded a
// subject root (tokens.Issuer.SubjectRootLoaded).
func (reg *Registry) SetSubjectRootLoaded(loaded bool) { reg.subjectRootLoaded = loaded }

// ErrNoSubjectRoot refuses to give a client its own sector while the IdP has
// no subject root: the client would otherwise land on the derivation root.
var ErrNoSubjectRoot = errors.New("no subject root is loaded: a client cannot be given its own subjects")

// subjectSector is the sector string SubjectFor is given for a client: the
// shared sector as it is, a v1 sector as it is, a v2 sector marked, and any
// other root unusable (no subject, so no token).
func subjectSector(sector, root string) string {
	switch {
	case sector == "":
		return ""
	case root == "v1":
		return sector
	case root == "v2":
		return tokens.SectorOnSubjectRoot(sector)
	default:
		return tokens.UnusableSector
	}
}

// SubjectSector is the sector string to derive this client's subjects with.
func (c *Client) SubjectSector() string { return subjectSector(c.Sector, c.SubjectRoot) }

// ErrAlreadyOwn refuses to give a client its own sector when it has one: a
// client pinned to the derivation root would otherwise move to the subject
// root, and every subject it sees would change. Moving a client from one
// root to the other is a re-key of its own, never this.
var ErrAlreadyOwn = errors.New("this client already has its own subjects; moving it to another root is a re-key, not a subject mode")

// ErrOwnToShared refuses to move a client with its own subjects to the shared
// sector unless the operator says the client is being re-keyed: back on its
// own later, it would land on the subject root with new subjects.
var ErrOwnToShared = errors.New("this client has its own subjects; moving it to the shared sector changes every subject it sees and needs rekey: true")

// errClientNotFound is a client id the registry does not have.
var errClientNotFound = errors.New("client not found")

// GiveOwnSector is the one way a client gets its own subjects: a shared
// client, on the subject root, refused while none is loaded and refused for
// a client that already has its own. Every path goes through it (creation,
// registration, the operator's subject mode).
func (reg *Registry) GiveOwnSector(clientID string) error {
	_, err := reg.giveOwnSector(clientID)
	return err
}

// giveOwnSector is GiveOwnSector, and how many consents moved with it.
func (reg *Registry) giveOwnSector(clientID string) (int, error) {
	if !reg.subjectRootLoaded {
		return 0, ErrNoSubjectRoot
	}
	return reg.changeSubjects(clientID, func(tx *sql.Tx) error {
		res, err := tx.Exec("UPDATE clients SET sector = client_id, subject_root = 'v2' WHERE client_id = ? AND sector = ''", clientID)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil {
			return err
		} else if n == 0 {
			return ErrAlreadyOwn
		}
		return nil
	})
}

// ProspectiveSubjectSector is the sector a client's subjects come from, or
// will come from once it is given its own: what POST /admin/subjects/for
// computes, so the site's re-key matches the subjects after the move.
func (reg *Registry) ProspectiveSubjectSector(clientID string) (string, error) {
	if _, err := reg.Get(clientID); err != nil {
		return "", err
	}
	if s := reg.SectorOf(clientID); s != "" {
		return s, nil
	}
	if !reg.subjectRootLoaded {
		return "", ErrNoSubjectRoot
	}
	return tokens.SectorOnSubjectRoot(clientID), nil
}

// NewRegistry creates a new client registry.
func NewRegistry(db *store.DB) *Registry {
	return &Registry{db: db}
}

// Get retrieves a client by ID.
func (reg *Registry) Get(clientID string) (*Client, error) {
	if IsOriginClientID(clientID) {
		return originClient(clientID)
	}
	var name, secretHash, redirectURIsJSON, requiredAttrsJSON, billingAccountID, rpID, sector, subjectRoot, socialJSON, originsJSON, appIDs, relaysJSON, privacyURL string
	var billableRP, platform int
	err := reg.db.QueryRow(
		"SELECT client_name, client_secret, redirect_uris, required_attributes, billable_rp, billing_account_id, rp_id, sector, subject_root, platform, social_providers, allowed_origins, app_ids, relays, privacy_policy_url FROM clients WHERE client_id = ?",
		clientID,
	).Scan(&name, &secretHash, &redirectURIsJSON, &requiredAttrsJSON, &billableRP, &billingAccountID, &rpID, &sector, &subjectRoot, &platform, &socialJSON, &originsJSON, &appIDs, &relaysJSON, &privacyURL)
	if err != nil {
		return nil, fmt.Errorf("client not found: %w", err)
	}

	var uris []string
	json.Unmarshal([]byte(redirectURIsJSON), &uris)

	var requiredAttrs []string
	json.Unmarshal([]byte(requiredAttrsJSON), &requiredAttrs)

	var social []string
	json.Unmarshal([]byte(socialJSON), &social)

	var origins []string
	json.Unmarshal([]byte(originsJSON), &origins)

	var relays []string
	json.Unmarshal([]byte(relaysJSON), &relays)

	var appOrigins []string
	for _, id := range strings.Split(appIDs, ",") {
		appOrigins = append(appOrigins, reg.AppOriginsOf(id)...)
	}

	return &Client{
		ClientID:           clientID,
		ClientName:         name,
		RedirectURIs:       uris,
		Confidential:       secretHash != "",
		RequiredAttributes: requiredAttrs,
		BillableRP:         billableRP != 0,
		BillingAccountID:   billingAccountID,
		RPID:               rpID,
		Sector:             sector,
		SubjectRoot:        subjectRoot,
		Platform:           platform != 0,
		SocialProviders:    social,
		AllowedOrigins:     origins,
		AppOrigins:         appOrigins,
		Relays:             relays,
		PrivacyPolicyURL:   privacyURL,
	}, nil
}

// SocialProvidersOf returns the external identity providers a client's
// users may sign in with, or nil when the client restricts nothing (or is
// unknown: an unknown client is refused elsewhere, never widened here).
func (reg *Registry) SocialProvidersOf(clientID string) []string {
	var raw string
	if err := reg.db.QueryRow("SELECT social_providers FROM clients WHERE client_id = ?", clientID).Scan(&raw); err != nil {
		return nil
	}
	var out []string
	_ = json.Unmarshal([]byte(raw), &out)
	if len(out) == 0 {
		return nil
	}
	return out
}

// validSocialProvider reports whether a provider name is a plausible
// identifier: lowercase letters, digits and dashes. Whether the identity
// provider is configured with it is the social handler's concern; a name
// it lacks is simply never offered.
func validSocialProvider(name string) bool {
	if name == "" || len(name) > 32 {
		return false
	}
	for _, c := range name {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}

// SetSocialProviders restricts a client's users to the named external
// identity providers; an empty list lifts the restriction. Names are
// lowercased and de-duplicated, in the order given.
func (reg *Registry) SetSocialProviders(clientID string, providers []string) ([]string, error) {
	clean := make([]string, 0, len(providers))
	seen := map[string]bool{}
	for _, p := range providers {
		p = strings.ToLower(strings.TrimSpace(p))
		if !validSocialProvider(p) {
			return nil, fmt.Errorf("invalid provider name %q", p)
		}
		if !seen[p] {
			seen[p] = true
			clean = append(clean, p)
		}
	}
	raw, _ := json.Marshal(clean)
	res, err := reg.db.Exec("UPDATE clients SET social_providers = ? WHERE client_id = ?", string(raw), clientID)
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, fmt.Errorf("client not found")
	}
	return clean, nil
}

// HandleSetSocialProviders restricts (or unrestricts) the external identity
// providers a client's users may sign in with. Admin token.
// POST /clients/{id}/social-providers {"providers": ["microsoft"]}
// An empty list means every provider the identity provider is configured
// with. The restriction is enforced on the social start path and reflected
// by GET /auth/social/providers?client_id=, so the sign-in gate shows only
// what is allowed and a page cannot widen it.
func HandleSetSocialProviders(reg *Registry, adminToken string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !adminauth.Allowed(r, adminToken) {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		clientID := r.PathValue("id")
		var req struct {
			Providers []string `json:"providers"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || clientID == "" {
			http.Error(w, `{"error":"client id and providers are required"}`, http.StatusBadRequest)
			return
		}
		clean, err := reg.SetSocialProviders(clientID, req.Providers)
		if err != nil {
			if err.Error() == "client not found" {
				http.Error(w, `{"error":"client not found"}`, http.StatusNotFound)
				return
			}
			http.Error(w, `{"error":"`+err.Error()+`"}`, http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"client_id": clientID, "providers": clean})
	}
}

// FederationOf returns a client's upstream registrations as stored
// (internal/federation owns the shape). An unknown client has none.
func (reg *Registry) FederationOf(clientID string) (string, error) {
	var raw string
	err := reg.db.QueryRow("SELECT federation FROM clients WHERE client_id = ?", clientID).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return raw, err
}

// SetFederation stores a client's upstream registrations.
func (reg *Registry) SetFederation(clientID, raw string) error {
	res, err := reg.db.Exec("UPDATE clients SET federation = ? WHERE client_id = ?", raw, clientID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("client not found")
	}
	return nil
}

// AllFederations returns every client's upstream registrations.
func (reg *Registry) AllFederations() (map[string]string, error) {
	rows, err := reg.db.Query("SELECT client_id, federation FROM clients WHERE federation NOT IN ('', '{}')")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var id, raw string
		if err := rows.Scan(&id, &raw); err != nil {
			return nil, err
		}
		out[id] = raw
	}
	return out, rows.Err()
}

// IsPlatform reports whether a client is a first-party control-plane client.
func (reg *Registry) IsPlatform(clientID string) bool {
	var platform int
	_ = reg.db.QueryRow("SELECT platform FROM clients WHERE client_id = ?", clientID).Scan(&platform)
	return platform != 0
}

// SetPlatform marks or unmarks a first-party control-plane client.
func (reg *Registry) SetPlatform(clientID string, platform bool) error {
	v := 0
	if platform {
		v = 1
	}
	res, err := reg.db.Exec("UPDATE clients SET platform = ? WHERE client_id = ?", v, clientID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("client not found")
	}
	return nil
}

// AnyAppAudience reports whether a client is a tool client: one with its own
// subjects, not a platform client, that an operator allowed to address any
// attested app (see AppSubjectSector).
func (reg *Registry) AnyAppAudience(clientID string) bool {
	var anyApp, platform int
	var sector string
	if err := reg.db.QueryRow("SELECT any_app_audience, platform, sector FROM clients WHERE client_id = ?", clientID).Scan(&anyApp, &platform, &sector); err != nil {
		return false
	}
	return anyApp != 0 && platform == 0 && sector != ""
}

// SetAnyAppAudience marks or unmarks a tool client. Only a client with its
// own subjects that is not a platform client may be one: a platform token
// or a shared subject must never reach an app through it.
func (reg *Registry) SetAnyAppAudience(clientID string, on bool) error {
	var platform int
	var sector string
	if err := reg.db.QueryRow("SELECT platform, sector FROM clients WHERE client_id = ?", clientID).Scan(&platform, &sector); err != nil {
		return fmt.Errorf("client not found")
	}
	if on && (platform != 0 || sector == "") {
		return fmt.Errorf("a tool client must have its own subjects and not be a platform client")
	}
	v := 0
	if on {
		v = 1
	}
	_, err := reg.db.Exec("UPDATE clients SET any_app_audience = ? WHERE client_id = ?", v, clientID)
	return err
}

// AppSubjectSector is the subject sector a tool client uses for a person at
// an attested app, and the client a relationship row for that subject
// belongs to. The app sees the person as its own sign-in does: the sector of
// the client that stands for the app (the account id when that client is in
// the shared sector). When no client claims the app, the subject is one of
// the tool and the app together, which no other app or client shares.
//
// The tool is never the sector, so an app cannot link a person by the tool
// they came through; the token's azp says which tool it was.
//
// An app claimed by more than one client is refused: which subject the app
// sees must never depend on the order the registry answers in.
func (reg *Registry) AppSubjectSector(appID, toolClientID string) (sector, holderClient string, err error) {
	id := NormaliseAppID(appID)
	if id == "" {
		return "", "", fmt.Errorf("app id %q is not 32 hex characters", appID)
	}
	owners, err := reg.clientsOfApp(id)
	if err != nil {
		return "", "", err
	}
	switch len(owners) {
	case 0:
		return "tool-app\x00" + toolClientID + "\x00" + id, toolClientID, nil
	case 1:
		return reg.SectorOf(owners[0]), owners[0], nil
	default:
		return "", "", fmt.Errorf("app %s is claimed by more than one client (%s)", id, strings.Join(owners, ", "))
	}
}

// clientsOfApp lists every client whose app_ids name the app.
func (reg *Registry) clientsOfApp(id string) ([]string, error) {
	rows, err := reg.db.Query("SELECT client_id, app_ids FROM clients WHERE app_ids LIKE ?", "%"+id+"%")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var clientID, raw string
		if err := rows.Scan(&clientID, &raw); err != nil {
			return nil, err
		}
		for _, cand := range strings.Split(raw, ",") {
			if NormaliseAppID(cand) == id {
				out = append(out, clientID)
				break
			}
		}
	}
	return out, rows.Err()
}

// AppIDsOf returns the attested app ids (OID 4.1, lowercase hex, no dashes)
// a client stands for. A client with its own subjects hands its subject only
// to these apps' enclaves, so another app cannot claim the client's id to
// learn the identifier a person has there.
func (reg *Registry) AppIDsOf(clientID string) []string {
	var raw string
	_ = reg.db.QueryRow("SELECT app_ids FROM clients WHERE client_id = ?", clientID).Scan(&raw)
	var out []string
	for _, id := range strings.Split(raw, ",") {
		if id = NormaliseAppID(id); id != "" {
			out = append(out, id)
		}
	}
	return out
}

// ClientOfApp returns the client that stands for an attested app, or "" when
// none claims it. An app belongs to one client; the first match wins if the
// registry were ever inconsistent.
func (reg *Registry) ClientOfApp(appID string) string {
	id := NormaliseAppID(appID)
	if id == "" {
		return ""
	}
	rows, err := reg.db.Query("SELECT client_id, app_ids FROM clients WHERE app_ids LIKE ?", "%"+id+"%")
	if err != nil {
		return ""
	}
	defer rows.Close()
	for rows.Next() {
		var clientID, raw string
		if err := rows.Scan(&clientID, &raw); err != nil {
			return ""
		}
		for _, cand := range strings.Split(raw, ",") {
			if NormaliseAppID(cand) == id {
				return clientID
			}
		}
	}
	return ""
}

// NormaliseAppID writes an app id as 32 lowercase hex characters, or "".
func NormaliseAppID(id string) string {
	id = strings.ToLower(strings.ReplaceAll(strings.TrimSpace(id), "-", ""))
	if len(id) != 32 || strings.Trim(id, "0123456789abcdef") != "" {
		return ""
	}
	return id
}

// SetAppIDs replaces the attested apps a client stands for. The consents of
// an app that comes to it or leaves it move too (changeSubjects); an app
// another client stands for is refused.
func (reg *Registry) SetAppIDs(clientID string, ids []string) error {
	_, err := reg.setAppIDs(clientID, ids)
	return err
}

// setAppIDs is SetAppIDs, and how many consents moved with it.
func (reg *Registry) setAppIDs(clientID string, ids []string) (int, error) {
	var clean []string
	for _, id := range ids {
		n := NormaliseAppID(id)
		if n == "" {
			return 0, fmt.Errorf("app id %q is not 32 hex characters", id)
		}
		clean = append(clean, n)
	}
	return reg.changeSubjects(clientID, func(tx *sql.Tx) error {
		_, err := tx.Exec("UPDATE clients SET app_ids = ? WHERE client_id = ?", strings.Join(clean, ","), clientID)
		return err
	})
}

// SetAllowedOrigins replaces the extra page origins allowed to run a client's
// sign-in.
func (reg *Registry) SetAllowedOrigins(clientID string, origins []string) error {
	clean := []string{}
	for _, o := range origins {
		n := NormaliseOrigin(o)
		if n == "" {
			return fmt.Errorf("origin %q must be an https origin", o)
		}
		clean = append(clean, n)
	}
	raw, err := json.Marshal(clean)
	if err != nil {
		return err
	}
	res, err := reg.db.Exec("UPDATE clients SET allowed_origins = ? WHERE client_id = ?", string(raw), clientID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("unknown client %q", clientID)
	}
	return nil
}

// maxAppOrigins bounds what one app may be served on: its platform name and
// a handful of custom domains.
const maxAppOrigins = 32

// AppOriginsOf returns the page origins an attested app is served on, as its
// control plane last reported them.
func (reg *Registry) AppOriginsOf(appID string) []string {
	id := NormaliseAppID(appID)
	if id == "" {
		return nil
	}
	var raw string
	_ = reg.db.QueryRow("SELECT origins FROM app_origins WHERE app_id = ?", id).Scan(&raw)
	var out []string
	_ = json.Unmarshal([]byte(raw), &out)
	return out
}

// SetAppOrigins replaces the page origins an attested app is served on. An
// empty list forgets the app.
func (reg *Registry) SetAppOrigins(appID string, origins []string) ([]string, error) {
	id := NormaliseAppID(appID)
	if id == "" {
		return nil, fmt.Errorf("app id %q is not 32 hex characters", appID)
	}
	if len(origins) > maxAppOrigins {
		return nil, fmt.Errorf("an app has at most %d origins", maxAppOrigins)
	}
	clean := []string{}
	seen := map[string]bool{}
	for _, o := range origins {
		n := NormaliseOrigin(o)
		if n == "" {
			return nil, fmt.Errorf("origin %q must be an https origin", o)
		}
		if !seen[n] {
			seen[n] = true
			clean = append(clean, n)
		}
	}
	if len(clean) == 0 {
		_, err := reg.db.Exec("DELETE FROM app_origins WHERE app_id = ?", id)
		return clean, err
	}
	raw, err := json.Marshal(clean)
	if err != nil {
		return nil, err
	}
	_, err = reg.db.Exec(
		`INSERT INTO app_origins (app_id, origins, updated_at) VALUES (?, ?, CURRENT_TIMESTAMP)
		 ON CONFLICT(app_id) DO UPDATE SET origins = excluded.origins, updated_at = CURRENT_TIMESTAMP`,
		id, string(raw))
	return clean, err
}

// HandleSetAppOrigins records where an attested app is served. The control
// plane that hosts the app calls it when the app's hostnames change, so the
// client standing for the app accepts sign-ins from them with no list kept
// by hand.
//
//	POST /admin/apps/{app_id}/origins  {"origins": ["https://app.example"]}   (admin token)
func HandleSetAppOrigins(reg *Registry, adminToken string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !adminauth.Allowed(r, adminToken) {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		var req struct {
			Origins []string `json:"origins"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 64*1024)).Decode(&req); err != nil {
			http.Error(w, `{"error":"invalid JSON body"}`, http.StatusBadRequest)
			return
		}
		appID := r.PathValue("app_id")
		origins, err := reg.SetAppOrigins(appID, req.Origins)
		if err != nil {
			http.Error(w, `{"error":"`+strings.ReplaceAll(err.Error(), `"`, "'")+`"}`, http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"app_id":    NormaliseAppID(appID),
			"origins":   origins,
			"client_id": reg.ClientOfApp(appID),
		})
	}
}

// HandleSetAllowedOrigins sets the extra page origins of a client.
//
//	POST /clients/{id}/origins  {"origins": ["https://app.example"]}   (admin token)
func HandleSetAllowedOrigins(reg *Registry, adminToken string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !adminauth.Allowed(r, adminToken) {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		var req struct {
			Origins []string `json:"origins"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 64*1024)).Decode(&req); err != nil {
			http.Error(w, `{"error":"invalid JSON body"}`, http.StatusBadRequest)
			return
		}
		clientID := r.PathValue("id")
		if err := reg.SetAllowedOrigins(clientID, req.Origins); err != nil {
			http.Error(w, `{"error":"`+strings.ReplaceAll(err.Error(), `"`, "'")+`"}`, http.StatusBadRequest)
			return
		}
		client, err := reg.Get(clientID)
		if err != nil {
			http.Error(w, `{"error":"client not found"}`, http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"client_id": clientID, "origins": client.AllowedOrigins})
	}
}

// HandleSetAppIDs sets the attested apps a client stands for.
//
//	POST /clients/{id}/apps  {"app_ids": ["<uuid or 32 hex>", ...]}   (admin token)
func HandleSetAppIDs(reg *Registry, adminToken string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !adminauth.Allowed(r, adminToken) {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		var req struct {
			AppIDs []string `json:"app_ids"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 64*1024)).Decode(&req); err != nil {
			http.Error(w, `{"error":"invalid JSON body"}`, http.StatusBadRequest)
			return
		}
		clientID := r.PathValue("id")
		moved, err := reg.setAppIDs(clientID, req.AppIDs)
		if err != nil {
			http.Error(w, `{"error":"`+strings.ReplaceAll(err.Error(), `"`, "'")+`"}`, http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"client_id": clientID, "app_ids": reg.AppIDsOf(clientID), "consents_moved": moved})
	}
}

// HandleSetAnyAppAudience marks or unmarks a tool client (AnyAppAudience).
//
//	POST /clients/{id}/any-app  {"enabled": true}   (admin token)
func HandleSetAnyAppAudience(reg *Registry, adminToken string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !adminauth.Allowed(r, adminToken) {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		var req struct {
			Enabled *bool `json:"enabled"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 4*1024)).Decode(&req); err != nil || req.Enabled == nil {
			http.Error(w, `{"error":"body must be {\"enabled\": true|false}"}`, http.StatusBadRequest)
			return
		}
		clientID := r.PathValue("id")
		if err := reg.SetAnyAppAudience(clientID, *req.Enabled); err != nil {
			http.Error(w, `{"error":"`+strings.ReplaceAll(err.Error(), `"`, "'")+`"}`, http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"client_id": clientID, "any_app_audience": reg.AnyAppAudience(clientID)})
	}
}

// Pseudo-clients: session and token kinds that are not registered clients
// and see the account itself (the shared sector). They are named here, so
// that any other id the registry does not hold gets no subject at all.
// sessions (APIKeyClientID, AppKeyClientID, WalletToolClientID) and spend
// (SessionClientPrefix) keep their own constants; cmd/idp's test checks they
// match these.
const (
	PseudoClientAPIKey      = "api-key"
	PseudoClientAppKey      = "app-key"
	PseudoClientWalletTool  = "privasys-wallet"
	PseudoClientSpendPrefix = "spend:"
)

// isSharedPseudoClient reports an id that stands for no registered client and
// sees the account: no client at all (an app no client claims), or one of the
// pseudo-clients above.
func isSharedPseudoClient(clientID string) bool {
	switch clientID {
	case "", PseudoClientAPIKey, PseudoClientAppKey, PseudoClientWalletTool:
		return true
	}
	return strings.HasPrefix(clientID, PseudoClientSpendPrefix)
}

// SectorOf returns the sector string a client's subjects are derived with
// (tokens.Issuer.SubjectFor). A pseudo-client sees the account (""); any other
// client the registry does not hold gets tokens.UnusableSector, so no subject
// and no token: never the account id by default.
func (reg *Registry) SectorOf(clientID string) string {
	if isSharedPseudoClient(clientID) {
		return ""
	}
	// An origin client is never stored: its sector is its own id, as Get says.
	if IsOriginClientID(clientID) {
		if c, err := originClient(clientID); err == nil {
			return c.SubjectSector()
		}
		return tokens.UnusableSector
	}
	var sector, root string
	if err := reg.db.QueryRow("SELECT sector, subject_root FROM clients WHERE client_id = ?", clientID).Scan(&sector, &root); err != nil {
		return tokens.UnusableSector
	}
	return subjectSector(sector, root)
}

// SetShared moves a client to the LEGACY shared sector (the account id as
// "sub"). Moving changes the "sub" the client sees for every one of its
// users, so it is an operator action, done with the client's owner, never a
// side effect. Giving a client its own sector is GiveOwnSector.
//
// A client with its own subjects moves only with rekey set: the operator
// says its data is being re-keyed, since every subject it sees changes now
// and again if it is later given its own sector (on the subject root).
func (reg *Registry) SetShared(clientID string, rekey bool) error {
	_, err := reg.setShared(clientID, rekey)
	return err
}

// setShared is SetShared, and how many consents moved with it.
func (reg *Registry) setShared(clientID string, rekey bool) (int, error) {
	return reg.changeSubjects(clientID, func(tx *sql.Tx) error {
		var sector string
		if err := tx.QueryRow("SELECT sector FROM clients WHERE client_id = ?", clientID).Scan(&sector); err != nil {
			return err
		}
		if sector != "" && !rekey {
			return ErrOwnToShared
		}
		_, err := tx.Exec("UPDATE clients SET sector = '' WHERE client_id = ?", clientID)
		return err
	})
}

// ResolveByRPID resolves a billable relying party's rp_id to its linked
// management-service billing account. Used by the API-fee sponsor path
// (x-privasys.price payer:"sponsor"): a priced tool names a request field
// carrying an rp_id, which the platform maps to the funded account that pays.
// Returns an error when no billable client claims that rp_id.
func (reg *Registry) ResolveByRPID(rpID string) (*Client, error) {
	if rpID == "" {
		return nil, fmt.Errorf("rp_id required")
	}
	var clientID, billingAccountID string
	var billableRP int
	err := reg.db.QueryRow(
		"SELECT client_id, billable_rp, billing_account_id FROM clients WHERE rp_id = ? AND billable_rp = 1 AND billing_account_id <> ''",
		rpID,
	).Scan(&clientID, &billableRP, &billingAccountID)
	if err != nil {
		return nil, fmt.Errorf("no billable relying party for rp_id %q: %w", rpID, err)
	}
	return &Client{
		ClientID:         clientID,
		BillableRP:       billableRP != 0,
		BillingAccountID: billingAccountID,
		RPID:             rpID,
	}, nil
}

// HandleResolveRP handles GET /internal/clients/resolve-rp?rp_id=... — resolve a
// relying party's rp_id to its funded billing account. Gated by the shared
// internal mgmt token (the same one the reserve path uses), NOT the admin
// token: the management-service calls this to price an API-fee sponsor call.
func HandleResolveRP(reg *Registry, mgmtToken string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// The control plane's own token, refused when none is configured
		// (mgmtTokenOK): never open.
		if !mgmtTokenOK(r, mgmtToken) {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		rpID := r.URL.Query().Get("rp_id")
		client, err := reg.ResolveByRPID(rpID)
		if err != nil {
			http.Error(w, `{"error":"unknown or unfunded relying party"}`, http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{
			"rp_id":              client.RPID,
			"billing_account_id": client.BillingAccountID,
		})
	}
}

// SetBilling marks a client as a billable relying party and links the
// management-service billing account + RP id (used by the voucher-mint path).
// rpID defaults to the client_id when empty. Returns the updated client.
func (reg *Registry) SetBilling(clientID string, billable bool, billingAccountID, rpID string) (*Client, error) {
	if rpID == "" {
		rpID = clientID
	}
	b := 0
	if billable {
		b = 1
	}
	res, err := reg.db.Exec(
		"UPDATE clients SET billable_rp = ?, billing_account_id = ?, rp_id = ? WHERE client_id = ?",
		b, billingAccountID, rpID, clientID,
	)
	if err != nil {
		return nil, fmt.Errorf("set billing: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, fmt.Errorf("client not found")
	}
	return reg.Get(clientID)
}

// validateRequiredAttributes rejects a registration that names no attribute, or
// one that is not in the canonical referential (shared/canonical-attributes.json).
//
// The whitelist is how a relying party declares what it consumes, so there is no
// such thing as attribute usage without one: a client that names nothing is
// asking for nothing, never for everything its runtime scope happens to reach.
// Requesting a key outside the referential is refused here, at registration,
// rather than silently dropped at /authorize.
func validateRequiredAttributes(requiredAttributes []string) error {
	if len(requiredAttributes) == 0 {
		return fmt.Errorf("required_attributes must name at least one attribute")
	}
	for _, a := range requiredAttributes {
		if !attributes.Keys[a] {
			return fmt.Errorf("unknown required attribute %q: not in the canonical referential", a)
		}
	}
	return nil
}

// Register creates a new OIDC client.
func (reg *Registry) Register(name string, redirectURIs []string, secret string, requiredAttributes []string) (*Client, error) {
	if !reg.subjectRootLoaded {
		return nil, ErrNoSubjectRoot
	}
	if err := validateRequiredAttributes(requiredAttributes); err != nil {
		return nil, err
	}

	b := make([]byte, 16)
	rand.Read(b)
	clientID := hex.EncodeToString(b)

	var secretHash string
	if secret != "" {
		h, err := bcrypt.GenerateFromPassword([]byte(secret), bcrypt.DefaultCost)
		if err != nil {
			return nil, fmt.Errorf("hash secret: %w", err)
		}
		secretHash = string(h)
	}

	urisJSON, _ := json.Marshal(redirectURIs)
	attrsJSON, _ := json.Marshal(requiredAttributes)

	// A client registered here is a third party: it gets its own sector, on
	// the subject root, so its users' subjects are its own and nobody else's.
	_, err := reg.db.Exec(
		"INSERT INTO clients (client_id, client_name, client_secret, redirect_uris, required_attributes, sector, subject_root) VALUES (?, ?, ?, ?, ?, ?, 'v2')",
		clientID, name, secretHash, string(urisJSON), string(attrsJSON), clientID,
	)
	if err != nil {
		return nil, fmt.Errorf("register client: %w", err)
	}

	return &Client{
		ClientID:           clientID,
		ClientName:         name,
		ClientSecret:       secret, // return plaintext only on creation
		RedirectURIs:       redirectURIs,
		Confidential:       secret != "",
		RequiredAttributes: requiredAttributes,
		Sector:             clientID,
		SubjectRoot:        "v2",
	}, nil
}

// RegisterWithID creates a client with a specific client_id (for pre-known clients).
func (reg *Registry) RegisterWithID(clientID, name string, redirectURIs []string, secret string, requiredAttributes []string) (*Client, error) {
	if IsOriginClientID(clientID) {
		return nil, errors.New("an origin: id names an origin client, which is never registered")
	}
	if clientID == "" || strings.ContainsFunc(clientID, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return nil, errors.New("a client id is printable text")
	}
	// A pseudo-client's name sees the account whatever a row says
	// (SectorOf), so no client may be registered under one.
	if isSharedPseudoClient(clientID) {
		return nil, errors.New("this id is reserved for a kind of session that is not a client")
	}
	if err := validateRequiredAttributes(requiredAttributes); err != nil {
		return nil, err
	}

	var secretHash string
	if secret != "" {
		h, err := bcrypt.GenerateFromPassword([]byte(secret), bcrypt.DefaultCost)
		if err != nil {
			return nil, fmt.Errorf("hash secret: %w", err)
		}
		secretHash = string(h)
	}

	urisJSON, _ := json.Marshal(redirectURIs)
	attrsJSON, _ := json.Marshal(requiredAttributes)

	_, err := reg.db.Exec(
		`INSERT INTO clients (client_id, client_name, client_secret, redirect_uris, required_attributes) VALUES (?, ?, ?, ?, ?)
		 ON CONFLICT(client_id) DO UPDATE SET client_name = excluded.client_name, client_secret = excluded.client_secret, redirect_uris = excluded.redirect_uris, required_attributes = excluded.required_attributes`,
		clientID, name, secretHash, string(urisJSON), string(attrsJSON),
	)
	if err != nil {
		return nil, fmt.Errorf("register client: %w", err)
	}

	return &Client{
		ClientID:           clientID,
		ClientName:         name,
		ClientSecret:       secret,
		RedirectURIs:       redirectURIs,
		Confidential:       secret != "",
		RequiredAttributes: requiredAttributes,
	}, nil
}

// VerifySecret checks whether the provided secret matches the client's stored hash.
// Returns true for public clients (no secret set) when secret is empty.
func (reg *Registry) VerifySecret(clientID, secret string) (bool, error) {
	// An origin client is never stored and has no secret: a public client
	// when its id names a valid origin.
	if IsOriginClientID(clientID) {
		if _, err := originClient(clientID); err != nil {
			return false, err
		}
		return secret == "", nil
	}
	var secretHash string
	err := reg.db.QueryRow("SELECT client_secret FROM clients WHERE client_id = ?", clientID).Scan(&secretHash)
	if err != nil {
		return false, fmt.Errorf("client not found: %w", err)
	}
	if secretHash == "" {
		return true, nil // public client
	}
	return bcrypt.CompareHashAndPassword([]byte(secretHash), []byte(secret)) == nil, nil
}

// HandleRegister is the HTTP handler for POST /clients.
func HandleRegister(reg *Registry, adminToken string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// Admin auth.
		if !adminauth.Allowed(r, adminToken) {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}

		var req struct {
			ClientID           string   `json:"client_id,omitempty"`
			ClientName         string   `json:"client_name"`
			ClientSecret       string   `json:"client_secret,omitempty"`
			RedirectURIs       []string `json:"redirect_uris"`
			RequiredAttributes []string `json:"required_attributes,omitempty"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, `{"error":"invalid request body"}`, http.StatusBadRequest)
			return
		}

		if req.ClientName == "" || len(req.RedirectURIs) == 0 {
			http.Error(w, `{"error":"client_name and redirect_uris required"}`, http.StatusBadRequest)
			return
		}

		var client *Client
		var err error
		if req.ClientID != "" {
			_, getErr := reg.Get(req.ClientID)
			isNew := getErr != nil
			// A client created here gets its own subjects, whatever its id,
			// so it is not created while that cannot be given.
			if isNew && !reg.subjectRootLoaded {
				http.Error(w, `{"error":"no subject root is loaded: a new client cannot be given its own subjects"}`, http.StatusServiceUnavailable)
				return
			}
			client, err = reg.RegisterWithID(req.ClientID, req.ClientName, req.RedirectURIs, req.ClientSecret, req.RequiredAttributes)
			// An existing client keeps what it has: moving it is explicit.
			if err == nil && isNew {
				if err = reg.GiveOwnSector(req.ClientID); err == nil {
					client.Sector, client.SubjectRoot = req.ClientID, "v2"
				}
			}
		} else {
			client, err = reg.Register(req.ClientName, req.RedirectURIs, req.ClientSecret, req.RequiredAttributes)
		}
		if errors.Is(err, ErrNoSubjectRoot) {
			http.Error(w, `{"error":"no subject root is loaded: a new client cannot be given its own subjects"}`, http.StatusServiceUnavailable)
			return
		}
		if err != nil {
			http.Error(w, fmt.Sprintf(`{"error":"%s"}`, err), http.StatusInternalServerError)
			return
		}

		adminauth.Created(r.Context(), client.ClientID)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		json.NewEncoder(w).Encode(client)
	}
}

// HandleSetBilling handles POST /clients/{id}/billing — flag a client as a
// billable relying party and link its management-service billing account +
// rp_id. Admin-token gated, like registration.
//
//	Request: {"billable_rp": true, "billing_account_id": "<uuid>", "rp_id": "..."}
func HandleSetBilling(reg *Registry, adminToken string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !adminauth.Allowed(r, adminToken) {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		clientID := r.PathValue("id")
		if clientID == "" {
			http.Error(w, `{"error":"client id required"}`, http.StatusBadRequest)
			return
		}
		var req struct {
			BillableRP       bool   `json:"billable_rp"`
			BillingAccountID string `json:"billing_account_id"`
			RPID             string `json:"rp_id"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, `{"error":"invalid request body"}`, http.StatusBadRequest)
			return
		}
		if req.BillableRP && req.BillingAccountID == "" {
			http.Error(w, `{"error":"billing_account_id required when billable_rp is true"}`, http.StatusBadRequest)
			return
		}
		client, err := reg.SetBilling(clientID, req.BillableRP, req.BillingAccountID, req.RPID)
		if err != nil {
			http.Error(w, fmt.Sprintf(`{"error":"%s"}`, err), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(client)
	}
}

// SpendJWKS returns the spend-key JWKS URI a non-enclave relying party
// registered (see HandleSetSpendJWKS), with its display name. ok is false
// when the client is unknown or publishes none. Platform apps never use
// this path: their keys are fetched from the enclave origin.
func (reg *Registry) SpendJWKS(clientID string) (uri, name string, ok bool) {
	err := reg.db.QueryRow(
		"SELECT spend_jwks_uri, client_name FROM clients WHERE client_id = ?", clientID,
	).Scan(&uri, &name)
	if err != nil || uri == "" {
		return "", "", false
	}
	return uri, name, true
}

// SetSpendJWKS records where a non-enclave relying party publishes its
// spend keys. An empty URI clears it.
func (reg *Registry) SetSpendJWKS(clientID, uri string) error {
	res, err := reg.db.Exec("UPDATE clients SET spend_jwks_uri = ? WHERE client_id = ?", uri, clientID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("client not found")
	}
	return nil
}

// HandleSetSpendJWKS handles POST /clients/{id}/spend — operator-gated like
// the other client mutations:
//
//	{"jwks_uri": "https://rp.example/.well-known/privasys-spend-keys.json"}
func HandleSetSpendJWKS(reg *Registry, adminToken string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !adminauth.Allowed(r, adminToken) {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		clientID := r.PathValue("id")
		if clientID == "" {
			http.Error(w, `{"error":"client id required"}`, http.StatusBadRequest)
			return
		}
		var req struct {
			JWKSURI string `json:"jwks_uri"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, `{"error":"invalid request body"}`, http.StatusBadRequest)
			return
		}
		if req.JWKSURI != "" && !strings.HasPrefix(req.JWKSURI, "https://") {
			http.Error(w, `{"error":"jwks_uri must be https"}`, http.StatusBadRequest)
			return
		}
		if err := reg.SetSpendJWKS(clientID, req.JWKSURI); err != nil {
			http.Error(w, fmt.Sprintf(`{"error":"%s"}`, err), http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{"client_id": clientID, "spend_jwks_uri": req.JWKSURI})
	}
}

// HandleSetSubjectMode serves POST /clients/{id}/subject (admin token).
//
//	{"mode": "own"}            the client's own subject per person (the rule)
//	{"mode": "legacy-shared"}  the account id itself, for a first-party client
//	                           whose cross-app dependencies have not moved yet
//
// Switching changes the "sub" the client sees for every user it has, so the
// client's data is re-keyed first (POST /admin/subjects/for gives the
// mapping), never as a side effect.
func HandleSetSubjectMode(reg *Registry, adminToken string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !adminauth.Allowed(r, adminToken) {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		clientID := r.PathValue("id")
		var req struct {
			Mode string `json:"mode"`
			// Rekey confirms that a client with its own subjects is moved
			// to the shared sector deliberately, with its data re-keyed.
			Rekey bool `json:"rekey,omitempty"`
			// Platform, when present, marks or unmarks a first-party
			// control-plane client (see Client.Platform).
			Platform *bool `json:"platform,omitempty"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || clientID == "" {
			http.Error(w, `{"error":"client id and mode are required"}`, http.StatusBadRequest)
			return
		}
		if req.Platform != nil {
			if err := reg.SetPlatform(clientID, *req.Platform); err != nil {
				http.Error(w, `{"error":"client not found"}`, http.StatusNotFound)
				return
			}
		}
		if req.Mode == "" && req.Platform != nil {
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]any{"client_id": clientID, "platform": *req.Platform})
			return
		}
		var moved int
		var err error
		switch req.Mode {
		case "own":
			moved, err = reg.giveOwnSector(clientID)
		case "legacy-shared":
			moved, err = reg.setShared(clientID, req.Rekey)
		default:
			http.Error(w, `{"error":"mode must be own or legacy-shared"}`, http.StatusBadRequest)
			return
		}
		switch {
		case errors.Is(err, ErrNoSubjectRoot):
			http.Error(w, `{"error":"no subject root is loaded: a client cannot be given its own subjects"}`, http.StatusServiceUnavailable)
			return
		case errors.Is(err, ErrAlreadyOwn), errors.Is(err, ErrOwnToShared), errors.Is(err, ErrAppClaimedTwice):
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusConflict)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
			return
		case errors.Is(err, errClientNotFound):
			http.Error(w, `{"error":"client not found"}`, http.StatusNotFound)
			return
		case err != nil:
			log.Printf("clients: subject mode of %s not changed: %v", clientID, err)
			http.Error(w, `{"error":"nothing was changed"}`, http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"client_id": clientID, "mode": req.Mode, "consents_moved": moved})
	}
}

// HandleClientAttributes serves the attributes a client may request, its
// required_attributes. Public: a registration is a statement of what a
// relying party consumes, nothing secret, and a relying party's own
// picker needs it to offer only what /authorize will put to the wallet.
func HandleClientAttributes(reg *Registry) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c, err := reg.Get(r.PathValue("id"))
		if err != nil {
			http.Error(w, `{"error":"client not found"}`, http.StatusNotFound)
			return
		}
		attrs := c.RequiredAttributes
		if attrs == nil {
			attrs = []string{}
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "public, max-age=300")
		w.Header().Set("Access-Control-Allow-Origin", "*")
		json.NewEncoder(w).Encode(map[string]any{"client_id": c.ClientID, "required_attributes": attrs})
	}
}

// SetRequiredAttributes replaces a client's attribute whitelist and
// nothing else, so an operator can widen or narrow what a client may
// request without re-registering it (which rewrites its name, redirect
// URIs and secret).
func (reg *Registry) SetRequiredAttributes(clientID string, attrs []string) (*Client, error) {
	if err := validateRequiredAttributes(attrs); err != nil {
		return nil, err
	}
	raw, _ := json.Marshal(attrs)
	res, err := reg.db.Exec("UPDATE clients SET required_attributes = ? WHERE client_id = ?", string(raw), clientID)
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, fmt.Errorf("client not found")
	}
	return reg.Get(clientID)
}

// HandleSetRequiredAttributes is the admin endpoint for SetRequiredAttributes.
// Request: {"required_attributes": ["name", "given_name_id", ...]}.
func HandleSetRequiredAttributes(reg *Registry, adminToken string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !adminauth.Allowed(r, adminToken) {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		var req struct {
			RequiredAttributes []string `json:"required_attributes"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, `{"error":"invalid request body"}`, http.StatusBadRequest)
			return
		}
		c, err := reg.SetRequiredAttributes(r.PathValue("id"), req.RequiredAttributes)
		if err != nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"client_id": c.ClientID, "required_attributes": c.RequiredAttributes})
	}
}
