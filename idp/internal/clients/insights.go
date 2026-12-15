// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package clients

// The usage-insights sign-in (plan eov-usage-insights §7 and §11.5).
//
// Each app's runtime serves a usage dashboard from its measured image, on the
// app's own host. A business user opens it and signs in with privasys.id on
// the hosted page /signin (oidc/signin.go), as client privasys-insights. The
// runtime started that sign-in, keeps its PKCE verifier, receives the code at
// its own callback, exchanges it itself and keeps the token: the page's
// scripts never hold one.
//
// The token's subject is the account id (no sector), the form the app's
// owners and metrics readers are listed in. That is acceptable here only
// because the token never leaves the runtime, and app code can never receive
// the code: the callback is a runtime path (/__privasys/...), never forwarded
// to an app. Its audience is that one app, app:<id>, and nothing else.
//
// For each app, the control plane registers the name shown on the sign-in
// and the exact callbacks of its runtimes (its host, its Mini enclave host,
// its custom domains):
//
//	PUT    /clients/privasys-insights/apps/{app_id}  {"app_name": "...", "redirect_uris": [...]}
//	GET    /clients/privasys-insights/apps/{app_id}
//	DELETE /clients/privasys-insights/apps/{app_id}
//
// (admin token). A sign-in for app X may only return to X's callbacks.

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/Privasys/idp/internal/adminauth"
)

// InsightsClientID is the usage-insights sign-in's client.
const InsightsClientID = "privasys-insights"

const (
	insightsMaxURIs      = 16
	insightsMaxNameRunes = 60
)

// insightsCallbackPath is the path of a runtime's insights callback: the
// app's own host form, or Mini's per-app form.
var insightsCallbackPath = regexp.MustCompile(`^/__privasys/insights/(?:[a-z0-9-]{1,64}/)?callback$`)

// insightsHost is a host name: DNS labels only, no port, no address literal.
var insightsHost = regexp.MustCompile(`^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$`)

// InsightsApp is an app's registration for the insights sign-in.
type InsightsApp struct {
	AppID        string   `json:"app_id"`
	AppName      string   `json:"app_name"`
	RedirectURIs []string `json:"redirect_uris"`
}

// CheckInsightsRedirect checks one callback: https, a host name with no port,
// no user, query or fragment, and exactly a runtime insights callback path.
func CheckInsightsRedirect(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.String() != raw {
		return fmt.Errorf("redirect_uri %q is not a plain URL", raw)
	}
	if u.Scheme != "https" || u.Opaque != "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawFragment != "" {
		return fmt.Errorf("redirect_uri %q must be https, with no user, query or fragment", raw)
	}
	if u.Port() != "" || !insightsHost.MatchString(u.Host) {
		return fmt.Errorf("redirect_uri %q must name a lowercase host with no port", raw)
	}
	if u.RawPath != "" || !insightsCallbackPath.MatchString(u.Path) {
		return fmt.Errorf("redirect_uri %q: the path must be /__privasys/insights/callback or /__privasys/insights/<app>/callback", raw)
	}
	return nil
}

// CheckInsightsAppName checks the name shown on the sign-in: one line of
// visible text, at most 60 characters, with no control, format or
// bidirectional characters and no surrounding space.
func CheckInsightsAppName(name string) error {
	if name == "" || name != strings.TrimSpace(name) || !utf8.ValidString(name) ||
		utf8.RuneCountInString(name) > insightsMaxNameRunes {
		return fmt.Errorf("app_name must be 1 to %d characters of text, with no surrounding space", insightsMaxNameRunes)
	}
	for _, r := range name {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == 0x180e || r == 0x2028 || r == 0x2029 ||
			(r >= 0x2060 && r <= 0x206f) {
			return errors.New("app_name must not contain control, format or bidirectional characters")
		}
	}
	return nil
}

// EnsureInsightsClient registers the insights client: public, no redirect of
// its own (each app's are registered per app) and no attributes, which an
// ordinary registration cannot be (RegisterWithID requires one). Its tokens
// are of their own kind whatever the row says (oidc.issueInsightsTokens).
func (reg *Registry) EnsureInsightsClient() error {
	_, err := reg.db.Exec(
		`INSERT INTO clients (client_id, client_name, client_secret, redirect_uris, required_attributes) VALUES (?, ?, '', '[]', '[]')
		 ON CONFLICT(client_id) DO UPDATE SET client_name = excluded.client_name, client_secret = '', redirect_uris = '[]', required_attributes = '[]'`,
		InsightsClientID, "Privasys usage insights")
	return err
}

// SetInsightsApp replaces an app's registration. An empty list keeps the
// name and removes every callback, so no sign-in can return to the app.
func (reg *Registry) SetInsightsApp(appID, name string, uris []string) (*InsightsApp, error) {
	id := NormaliseAppID(appID)
	if id == "" {
		return nil, fmt.Errorf("app id %q is not 32 hex characters", appID)
	}
	if err := CheckInsightsAppName(name); err != nil {
		return nil, err
	}
	if len(uris) > insightsMaxURIs {
		return nil, fmt.Errorf("at most %d redirect_uris", insightsMaxURIs)
	}
	seen := map[string]bool{}
	clean := make([]string, 0, len(uris))
	for _, u := range uris {
		if err := CheckInsightsRedirect(u); err != nil {
			return nil, err
		}
		if seen[u] {
			return nil, fmt.Errorf("redirect_uri %q is listed twice", u)
		}
		seen[u] = true
		clean = append(clean, u)
	}
	raw, _ := json.Marshal(clean)
	if _, err := reg.db.Exec(
		`INSERT INTO insights_apps (app_id, app_name, redirect_uris, updated_at) VALUES (?, ?, ?, CURRENT_TIMESTAMP)
		 ON CONFLICT(app_id) DO UPDATE SET app_name = excluded.app_name, redirect_uris = excluded.redirect_uris, updated_at = CURRENT_TIMESTAMP`,
		id, name, string(raw)); err != nil {
		return nil, fmt.Errorf("register insights app: %w", err)
	}
	return &InsightsApp{AppID: id, AppName: name, RedirectURIs: clean}, nil
}

// InsightsApp reads an app's registration; nil when it has none.
func (reg *Registry) InsightsApp(appID string) (*InsightsApp, error) {
	id := NormaliseAppID(appID)
	if id == "" {
		return nil, nil
	}
	var name, raw string
	err := reg.db.QueryRow("SELECT app_name, redirect_uris FROM insights_apps WHERE app_id = ?", id).Scan(&name, &raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	a := &InsightsApp{AppID: id, AppName: name, RedirectURIs: []string{}}
	if err := json.Unmarshal([]byte(raw), &a.RedirectURIs); err != nil {
		return nil, fmt.Errorf("insights app %s: %w", id, err)
	}
	return a, nil
}

// DeleteInsightsApp removes an app's registration (the app was deleted).
func (reg *Registry) DeleteInsightsApp(appID string) error {
	id := NormaliseAppID(appID)
	if id == "" {
		return fmt.Errorf("app id %q is not 32 hex characters", appID)
	}
	_, err := reg.db.Exec("DELETE FROM insights_apps WHERE app_id = ?", id)
	return err
}

// HandleInsightsApp serves the control plane's registration of an app for
// the insights sign-in (admin token). Every call is in the operator's record,
// with its caller, the app and the values set.
func HandleInsightsApp(reg *Registry, adminToken string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !adminauth.Allowed(r, adminToken) {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		appID := r.PathValue("app_id")
		if NormaliseAppID(appID) == "" {
			http.Error(w, `{"error":"app_id must be 32 hex characters"}`, http.StatusBadRequest)
			return
		}
		fail := func(status int, err error) {
			http.Error(w, `{"error":"`+strings.ReplaceAll(err.Error(), `"`, "'")+`"}`, status)
		}
		var out *InsightsApp
		switch r.Method {
		case http.MethodPut:
			var req struct {
				AppName      string   `json:"app_name"`
				RedirectURIs []string `json:"redirect_uris"`
			}
			dec := json.NewDecoder(io.LimitReader(r.Body, 16*1024))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&req); err != nil || req.RedirectURIs == nil {
				http.Error(w, `{"error":"body must be {\"app_name\": \"...\", \"redirect_uris\": [...]}"}`, http.StatusBadRequest)
				return
			}
			a, err := reg.SetInsightsApp(appID, req.AppName, req.RedirectURIs)
			if err != nil {
				fail(http.StatusBadRequest, err)
				return
			}
			out = a
		case http.MethodGet:
			a, err := reg.InsightsApp(appID)
			if err != nil {
				fail(http.StatusInternalServerError, err)
				return
			}
			if a == nil {
				http.Error(w, `{"error":"no registration for this app"}`, http.StatusNotFound)
				return
			}
			out = a
		case http.MethodDelete:
			if err := reg.DeleteInsightsApp(appID); err != nil {
				fail(http.StatusInternalServerError, err)
				return
			}
			w.WriteHeader(http.StatusNoContent)
			return
		default:
			http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(out)
	}
}
