// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package oidc

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Privasys/idp/internal/clients"
	"github.com/Privasys/idp/internal/store"
	"github.com/Privasys/idp/internal/tokens"
)

const (
	insApp      = "304e0fe62f80473aa8c768916de8db65"
	insCallback = "https://dash.apps.privasys.org/__privasys/insights/callback"
	insState    = "state-0123456789abcdef"
	insNonce    = "nonce-0123456789abcdef"
)

func newSignInEnv(t *testing.T) (*clients.Registry, *store.DB, *tokens.Issuer) {
	t.Helper()
	dir := t.TempDir()
	db, err := store.Open(filepath.Join(dir, "idp.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	iss, err := tokens.NewIssuer(filepath.Join(dir, "key.pem"), "https://privasys.id")
	if err != nil {
		t.Fatal(err)
	}
	reg := clients.NewRegistry(db)
	loadTestSubjectRoot(t, dir, db, iss, reg)
	if err := reg.EnsureInsightsClient(); err != nil {
		t.Fatal(err)
	}
	if _, err := reg.SetInsightsApp(insApp, "Shop analytics", []string{insCallback,
		"https://enclave-1.privasys.org/__privasys/insights/shop/callback"}); err != nil {
		t.Fatal(err)
	}
	return reg, db, iss
}

func signInQuery() url.Values {
	return url.Values{
		"client_id":             {clients.InsightsClientID},
		"response_type":         {"code"},
		"redirect_uri":          {insCallback},
		"scope":                 {"openid audience:app:" + insApp},
		"state":                 {insState},
		"nonce":                 {insNonce},
		"code_challenge":        {testPKCEChallenge},
		"code_challenge_method": {"S256"},
	}
}

// Every parameter is checked before anything is shown; a refusal is a page
// on privasys.id and never a redirect.
func TestSignInRefusals(t *testing.T) {
	reg, _, _ := newSignInEnv(t)
	ss := NewSessionStore()
	h := HandleSignInPage(reg, ss, "https://privasys.id")
	cases := map[string]func(q url.Values){
		"another client": func(q url.Values) { q.Set("client_id", "privasys-cli") },
		"no client":      func(q url.Values) { q.Del("client_id") },
		"token response": func(q url.Values) { q.Set("response_type", "token") },
		"no audience":    func(q url.Values) { q.Set("scope", "openid") },
		"no openid":      func(q url.Values) { q.Set("scope", "audience:app:"+insApp) },
		"two audiences": func(q url.Values) {
			q.Set("scope", "openid audience:app:"+insApp+" audience:app:"+strings.Repeat("ab", 16))
		},
		"a platform audience":   func(q url.Values) { q.Set("scope", "openid audience:privasys-platform") },
		"offline_access":        func(q url.Values) { q.Set("scope", "openid offline_access audience:app:"+insApp) },
		"profile":               func(q url.Values) { q.Set("scope", "openid profile audience:app:"+insApp) },
		"a dashed app id":       func(q url.Values) { q.Set("scope", "openid audience:app:304e0fe6-2f80-473a-a8c7-68916de8db65") },
		"upper-case app id":     func(q url.Values) { q.Set("scope", "openid audience:app:"+strings.ToUpper(insApp)) },
		"an unregistered app":   func(q url.Values) { q.Set("scope", "openid audience:app:"+strings.Repeat("cd", 16)) },
		"another callback":      func(q url.Values) { q.Set("redirect_uri", "https://evil.example/__privasys/insights/callback") },
		"a callback with query": func(q url.Values) { q.Set("redirect_uri", insCallback+"?x=1") },
		"no redirect":           func(q url.Values) { q.Del("redirect_uri") },
		"no state":              func(q url.Values) { q.Del("state") },
		"a short state":         func(q url.Values) { q.Set("state", "abc") },
		"no nonce":              func(q url.Values) { q.Del("nonce") },
		"no challenge":          func(q url.Values) { q.Del("code_challenge") },
		"a plain challenge":     func(q url.Values) { q.Set("code_challenge_method", "plain") },
		"no challenge method":   func(q url.Values) { q.Del("code_challenge_method") },
		"a short challenge":     func(q url.Values) { q.Set("code_challenge", "abc") },
		"attributes":            func(q url.Values) { q.Set("attributes", "email") },
		"acr_values":            func(q url.Values) { q.Set("acr_values", "device") },
		"prompt=none":           func(q url.Values) { q.Set("prompt", "none") },
		"another app's callback": func(q url.Values) {
			q.Set("redirect_uri", "https://other.apps.privasys.org/__privasys/insights/callback")
		},
	}
	for name, change := range cases {
		q := signInQuery()
		change(q)
		rec := httptest.NewRecorder()
		h(rec, httptest.NewRequest("GET", "/signin?"+q.Encode(), nil))
		if rec.Code == http.StatusOK || rec.Header().Get("Location") != "" || len(rec.Result().Cookies()) != 0 {
			t.Errorf("%s: %d, location %q, cookies %d", name, rec.Code, rec.Header().Get("Location"), len(rec.Result().Cookies()))
		}
		if !strings.Contains(rec.Header().Get("Content-Security-Policy"), "frame-ancestors 'none'") {
			t.Errorf("%s: no frame-ancestors 'none'", name)
		}
	}
	if len(ss.sessions) != 0 {
		t.Fatalf("a refused request opened %d sessions", len(ss.sessions))
	}
}

// openSignIn opens a sign-in and returns the session and the browser's
// cookie.
func openSignIn(t *testing.T, reg *clients.Registry, ss *SessionStore) (*AuthSession, *http.Cookie) {
	t.Helper()
	rec := httptest.NewRecorder()
	HandleSignInPage(reg, ss, "https://privasys.id")(rec, httptest.NewRequest("GET", "/signin?"+signInQuery().Encode(), nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("signin: %d %s", rec.Code, rec.Body)
	}
	csp := rec.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "frame-ancestors 'none'") || strings.Contains(csp, "unsafe-inline") {
		t.Fatalf("csp %q", csp)
	}
	cookies := rec.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != SignInCookie || !cookies[0].Secure || !cookies[0].HttpOnly ||
		cookies[0].SameSite != http.SameSiteStrictMode || cookies[0].Path != "/" {
		t.Fatalf("cookie %+v", cookies)
	}
	if len(ss.sessions) != 1 {
		t.Fatalf("%d sessions", len(ss.sessions))
	}
	var s *AuthSession
	for _, v := range ss.sessions {
		s = v
	}
	body := rec.Body.String()
	for _, want := range []string{`data-session="` + s.SessionID + `"`, `data-app="Shop analytics"`, `data-host="dash.apps.privasys.org"`} {
		if !strings.Contains(body, want) {
			t.Fatalf("page lacks %s", want)
		}
	}
	if s.Facts.Insights == nil || s.Facts.Insights.AppName != "Shop analytics" || s.Facts.Insights.ReturnHost != "dash.apps.privasys.org" {
		t.Fatalf("display %+v", s.Facts.Insights)
	}
	return s, cookies[0]
}

// The code is the opening browser's alone: /signin/status gives it only with
// the cookie, and nothing else ever does.
func TestSignInCodeGoesOnlyToItsBrowser(t *testing.T) {
	reg, _, _ := newSignInEnv(t)
	ss := NewSessionStore()
	codes := NewCodeStore()
	s, cookie := openSignIn(t, reg, ss)

	get := func(h http.HandlerFunc, path string, c *http.Cookie) (int, map[string]any) {
		req := httptest.NewRequest("GET", path, nil)
		if c != nil {
			req.AddCookie(c)
		}
		rec := httptest.NewRecorder()
		h(rec, req)
		var out map[string]any
		json.NewDecoder(rec.Body).Decode(&out)
		return rec.Code, out
	}
	statusPath := "/signin/status?session_id=" + s.SessionID
	other := &http.Cookie{Name: SignInCookie, Value: strings.Repeat("A", 43)}
	for name, c := range map[string]*http.Cookie{"no cookie": nil, "another browser": other} {
		if code, _ := get(HandleSignInStatus(ss), statusPath, c); code != http.StatusNotFound {
			t.Errorf("status, %s: %d", name, code)
		}
		if code, _ := get(HandleSignInSession(ss, "https://privasys.id"), "/signin/session?session_id="+s.SessionID, c); code != http.StatusNotFound {
			t.Errorf("session, %s: %d", name, code)
		}
	}
	code, out := get(HandleSignInSession(ss, "https://privasys.id"), "/signin/session?session_id="+s.SessionID, cookie)
	if code != http.StatusOK || out["app_name"] != "Shop analytics" || out["return_host"] != "dash.apps.privasys.org" ||
		!strings.HasPrefix(out["qr_payload"].(string), "https://privasys.id/scp?p=") {
		t.Fatalf("session: %d %v", code, out)
	}
	if code, out := get(HandleSignInStatus(ss), statusPath, cookie); code != http.StatusOK || out["authenticated"] != false || out["redirect"] != nil {
		t.Fatalf("pending status: %d %v", code, out)
	}

	// The passkey or the wallet completes it, as the FIDO2 handler does.
	authCode := codes.Create(&AuthCode{ClientID: s.ClientID, RedirectURI: s.RedirectURI, UserID: "u1", Scope: s.Scope,
		Nonce: s.Nonce, CodeChallenge: s.CodeChallenge, CodeChallengeMethod: "S256", AuthTime: time.Now()})
	ss.Complete(s.SessionID, "u1", authCode)

	code, out = get(HandleSignInStatus(ss), statusPath, cookie)
	want := insCallback + "?code=" + url.QueryEscape(authCode) + "&state=" + insState
	if code != http.StatusOK || out["authenticated"] != true || out["redirect"] != want {
		t.Fatalf("done status: %d %v", code, out)
	}
	if code, _ := get(HandleSignInStatus(ss), statusPath, other); code != http.StatusNotFound {
		t.Fatalf("done status, another browser: %d", code)
	}
	// The ordinary routes never give it.
	code, out = get(HandleSessionStatus(ss), "/session/status?session_id="+s.SessionID, nil)
	if code != http.StatusOK || out["redirect_uri"] != nil || strings.Contains(strings.Join(mapStrings(out), " "), authCode) {
		t.Fatalf("session/status gave %v", out)
	}
	rec := httptest.NewRecorder()
	HandleSessionComplete(codes, ss)(rec, httptest.NewRequest("POST", "/session/complete",
		strings.NewReader(`{"session_id":"`+s.SessionID+`"}`)))
	if rec.Code != http.StatusForbidden || strings.Contains(rec.Body.String(), authCode) {
		t.Fatalf("session/complete: %d %s", rec.Code, rec.Body)
	}
}

func mapStrings(m map[string]any) []string {
	var out []string
	for _, v := range m {
		if s, ok := v.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// /authorize never opens an insights sign-in: only /signin does.
func TestAuthorizeRefusesInsights(t *testing.T) {
	reg, _, _ := newSignInEnv(t)
	q := signInQuery()
	rec := httptest.NewRecorder()
	HandleAuthorize(reg, NewSessionStore(), "https://privasys.id", nil, nil)(rec, httptest.NewRequest("GET", "/authorize?"+q.Encode(), nil))
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "unauthorized_client") {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
}

// The token: aud app:<id>, the account's own subject, azp the client, no
// roles, no attributes, no session and no refresh token, for 15 minutes.
func TestInsightsTokens(t *testing.T) {
	reg, db, iss := newSignInEnv(t)
	if _, err := db.Exec("INSERT OR IGNORE INTO users (user_id) VALUES ('acct-1')"); err != nil {
		t.Fatal(err)
	}
	if err := db.GrantRole("acct-1", "app:"+insApp+":admin", "test"); err != nil {
		t.Logf("role: %v", err)
	}
	ss := NewSessionStore()
	codes := NewCodeStore()
	s, _ := openSignIn(t, reg, ss)
	authCode := codes.Create(&AuthCode{ClientID: s.ClientID, RedirectURI: s.RedirectURI, UserID: "acct-1", Scope: s.Scope,
		Nonce: s.Nonce, CodeChallenge: s.CodeChallenge, CodeChallengeMethod: "S256", AuthTime: time.Now(),
		AMR: []string{"webauthn"}, Attributes: map[string]string{"email": "a@example.org"}})
	ss.Complete(s.SessionID, "acct-1", authCode)

	h := HandleToken(reg, codes, NewDeviceStore(), ss, iss, db, nil, nil)
	form := url.Values{"grant_type": {"authorization_code"}, "code": {authCode}, "client_id": {clients.InsightsClientID},
		"redirect_uri": {insCallback}, "code_verifier": {"wrong-verifier-0123456789012345678901234567"}}
	if code, _ := postForm(t, h, "/token", form); code == http.StatusOK {
		t.Fatal("a wrong verifier: accepted")
	}
	authCode = codes.Create(&AuthCode{ClientID: s.ClientID, RedirectURI: s.RedirectURI, UserID: "acct-1", Scope: s.Scope,
		Nonce: s.Nonce, CodeChallenge: s.CodeChallenge, CodeChallengeMethod: "S256", AuthTime: time.Now()})
	form.Set("code", authCode)
	form.Set("code_verifier", testPKCEVerifier)
	code, body := postForm(t, h, "/token", form)
	if code != http.StatusOK {
		t.Fatalf("token: %d %v", code, body)
	}
	if body["refresh_token"] != nil {
		t.Fatal("a refresh token")
	}
	claims, err := iss.VerifyAccessTokenFor(body["access_token"].(string), func(aud string) bool { return aud == "app:"+insApp })
	if err != nil {
		t.Fatal(err)
	}
	if claims["sub"] != "acct-1" || claims["azp"] != clients.InsightsClientID || claims["roles"] != nil ||
		claims["email"] != nil || claims["sid"] != nil {
		t.Fatalf("claims %v", claims)
	}
	exp, iat := claims["exp"].(float64), claims["iat"].(float64)
	if exp-iat != 15*60 {
		t.Fatalf("lifetime %v", exp-iat)
	}
}

// The registration: exact callbacks of the runtime's path, at most 16, a
// name of visible text.
func TestInsightsRegistration(t *testing.T) {
	reg, _, _ := newSignInEnv(t)
	good := []string{
		"https://dash.apps.privasys.org/__privasys/insights/callback",
		"https://enclave-1.privasys.org/__privasys/insights/my-app/callback",
		"https://usage.example.co.uk/__privasys/insights/callback",
	}
	if _, err := reg.SetInsightsApp(insApp, "Shop", good); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		"http://dash.apps.privasys.org/__privasys/insights/callback",
		"https://dash.apps.privasys.org:8443/__privasys/insights/callback",
		"https://u@dash.apps.privasys.org/__privasys/insights/callback",
		"https://dash.apps.privasys.org/__privasys/insights/callback?x=1",
		"https://dash.apps.privasys.org/__privasys/insights/callback#f",
		"https://dash.apps.privasys.org/__privasys/insights/callback/",
		"https://dash.apps.privasys.org/__privasys/insights/",
		"https://dash.apps.privasys.org/insights/callback",
		"https://dash.apps.privasys.org/__privasys/insights/a/b/callback",
		"https://dash.apps.privasys.org/__privasys/insights/A/callback",
		"https://dash.apps.privasys.org/__privasys/insights/%63allback",
		"https://Dash.apps.privasys.org/__privasys/insights/callback",
		"https://192.0.2.1/__privasys/insights/callback",
		"https://localhost/__privasys/insights/callback",
		"//dash.apps.privasys.org/__privasys/insights/callback",
	} {
		if err := clients.CheckInsightsRedirect(bad); err == nil {
			t.Errorf("%s: accepted", bad)
		}
	}
	many := make([]string, 17)
	for i := range many {
		many[i] = "https://h" + string(rune('a'+i)) + ".example.org/__privasys/insights/callback"
	}
	if _, err := reg.SetInsightsApp(insApp, "Shop", many); err == nil {
		t.Error("17 callbacks: accepted")
	}
	if _, err := reg.SetInsightsApp(insApp, "Shop", []string{good[0], good[0]}); err == nil {
		t.Error("a callback twice: accepted")
	}
	for _, name := range []string{"", " Shop", "Shop‮", "Sh​op", "Shop\n", strings.Repeat("x", 61)} {
		if _, err := reg.SetInsightsApp(insApp, name, good); err == nil {
			t.Errorf("name %q: accepted", name)
		}
	}
	if _, err := reg.SetInsightsApp("not-an-id", "Shop", good); err == nil {
		t.Error("a bad app id: accepted")
	}
	a, err := reg.InsightsApp("304e0fe6-2f80-473a-a8c7-68916de8db65")
	if err != nil || a == nil || a.AppName != "Shop" || len(a.RedirectURIs) != 3 {
		t.Fatalf("read back %+v %v", a, err)
	}
	if _, err := reg.SetInsightsApp(insApp, "Shop", []string{}); err != nil {
		t.Fatal(err)
	}
	if a, _ := reg.InsightsApp(insApp); a == nil || len(a.RedirectURIs) != 0 {
		t.Fatalf("cleared %+v", a)
	}
	if err := reg.DeleteInsightsApp(insApp); err != nil {
		t.Fatal(err)
	}
	if a, _ := reg.InsightsApp(insApp); a != nil {
		t.Fatalf("deleted %+v", a)
	}
}

// The admin route is the admin's only.
func TestInsightsRegistrationRoute(t *testing.T) {
	reg, _, _ := newSignInEnv(t)
	admin := strings.Repeat("t", 40)
	h := clients.HandleInsightsApp(reg, admin)
	mux := http.NewServeMux()
	mux.HandleFunc("PUT /clients/privasys-insights/apps/{app_id}", h)
	mux.HandleFunc("GET /clients/privasys-insights/apps/{app_id}", h)
	put := func(token, body string) int {
		req := httptest.NewRequest("PUT", "/clients/privasys-insights/apps/"+insApp, strings.NewReader(body))
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec.Code
	}
	body := `{"app_name":"Shop","redirect_uris":["` + insCallback + `"]}`
	if c := put("", body); c != http.StatusUnauthorized {
		t.Errorf("no token: %d", c)
	}
	if c := put("wrong", body); c != http.StatusUnauthorized {
		t.Errorf("wrong token: %d", c)
	}
	if c := put(admin, `{"app_name":"Shop","redirect_uris":["`+insCallback+`"],"x":1}`); c != http.StatusBadRequest {
		t.Errorf("an unknown field: %d", c)
	}
	if c := put(admin, `{"app_name":"Shop"}`); c != http.StatusBadRequest {
		t.Errorf("no list: %d", c)
	}
	if c := put(admin, body); c != http.StatusOK {
		t.Errorf("admin: %d", c)
	}
}
