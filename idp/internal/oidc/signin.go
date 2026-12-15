// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package oidc

// The hosted sign-in of the usage-insights dashboard (clients/insights.go).
//
//	GET /signin?client_id=privasys-insights&response_type=code&redirect_uri=…&
//	    scope=openid audience:app:<32 hex>&state=…&nonce=…&code_challenge=…&
//	    code_challenge_method=S256
//
// An app's runtime sends the browser here. Every parameter is checked before
// anything is shown, and a refusal is a page on privasys.id, never a
// redirect. A valid request becomes a pending sign-in bound to this browser
// by a cookie, and the page runs the ceremony on it with the frame (its
// signinRequest mode, on privasys.id's own pages only). What the page and the
// wallet show (the app's name and the host it returns to) comes from the
// app's registration, never from the request.
//
// The code goes only to the browser that started the sign-in: the page reads
// it from /signin/status with the cookie, and navigates to the registered
// callback. /session/status and /session/complete never give an insights
// code, and /authorize does not open insights sign-ins at all.
//
//	GET /signin/session?session_id=…   (cookie) what the frame needs
//	GET /signin/status?session_id=…    (cookie) {"authenticated", "redirect"}

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"log"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/Privasys/idp/internal/caller"
	"github.com/Privasys/idp/internal/clients"
	"github.com/Privasys/idp/internal/site"
	"github.com/Privasys/idp/internal/tokens"
)

//go:embed signin_page.html
var signInPageHTML []byte

// SignInCookie binds a pending insights sign-in to the browser that opened it.
const SignInCookie = "__Host-privasys-signin"

// InsightsDisplay is what the page and the wallet show for an insights
// sign-in, from the app's registration.
type InsightsDisplay struct {
	AppID      string `json:"app_id"`
	AppName    string `json:"app_name"`
	ReturnHost string `json:"return_host"`
}

var (
	// signInState and signInNonce are opaque values of the runtime's choosing.
	signInState = regexp.MustCompile(`^[A-Za-z0-9._~-]{16,256}$`)
	// signInChallenge is base64url(SHA-256(verifier)), unpadded.
	signInChallenge = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
)

// insightsAudience reads an insights sign-in's scope: exactly "openid" and one
// "audience:app:<32 lowercase hex>", in any order, and nothing else. It
// returns the app id.
func insightsAudience(scope string) (string, error) {
	app, openid := "", false
	for _, s := range strings.Fields(scope) {
		switch {
		case s == "openid" && !openid:
			openid = true
		case strings.HasPrefix(s, "audience:app:") && app == "":
			id := strings.TrimPrefix(s, "audience:app:")
			if clients.NormaliseAppID(id) != id {
				return "", fmt.Errorf("the audience must be app:<32 lowercase hex>")
			}
			app = id
		default:
			return "", fmt.Errorf("the scope is openid and one audience:app:<id>, nothing else")
		}
	}
	if !openid || app == "" {
		return "", fmt.Errorf("the scope is openid and one audience:app:<id>")
	}
	return app, nil
}

// signInRequest is a checked insights sign-in request.
type signInRequest struct {
	redirectURI, scope, state, nonce, challenge string
	display                                     InsightsDisplay
}

// checkSignInRequest checks every parameter of GET /signin.
func checkSignInRequest(reg *clients.Registry, q url.Values) (*signInRequest, error) {
	if q.Get("client_id") != clients.InsightsClientID {
		return nil, fmt.Errorf("this sign-in is for %s only", clients.InsightsClientID)
	}
	if q.Get("response_type") != "code" {
		return nil, fmt.Errorf("response_type must be code")
	}
	if q.Get("prompt") != "" || q.Get("attributes") != "" || q.Get("acr_values") != "" {
		return nil, fmt.Errorf("prompt, attributes and acr_values are not accepted here")
	}
	appID, err := insightsAudience(q.Get("scope"))
	if err != nil {
		return nil, err
	}
	app, err := reg.InsightsApp(appID)
	if err != nil {
		return nil, fmt.Errorf("the app's registration cannot be read")
	}
	if app == nil {
		return nil, fmt.Errorf("this app has no usage dashboard registered")
	}
	redirectURI := q.Get("redirect_uri")
	registered := false
	for _, u := range app.RedirectURIs {
		if u == redirectURI {
			registered = true
			break
		}
	}
	if !registered {
		return nil, fmt.Errorf("redirect_uri is not one of this app's dashboard callbacks")
	}
	if !signInState.MatchString(q.Get("state")) {
		return nil, fmt.Errorf("state must be 16 to 256 URL-safe characters")
	}
	if !signInState.MatchString(q.Get("nonce")) {
		return nil, fmt.Errorf("nonce must be 16 to 256 URL-safe characters")
	}
	if q.Get("code_challenge_method") != "S256" || !signInChallenge.MatchString(q.Get("code_challenge")) {
		return nil, fmt.Errorf("code_challenge must be an S256 challenge, with code_challenge_method=S256")
	}
	u, _ := url.Parse(redirectURI) // checked at registration
	return &signInRequest{
		redirectURI: redirectURI,
		scope:       "openid audience:app:" + appID,
		state:       q.Get("state"),
		nonce:       q.Get("nonce"),
		challenge:   q.Get("code_challenge"),
		display:     InsightsDisplay{AppID: appID, AppName: app.AppName, ReturnHost: u.Host},
	}, nil
}

// signInBinding is the browser's binding secret: the cookie it already has
// (so several tabs can sign in at once), or a new one.
func signInBinding(r *http.Request) (secret string, fresh bool) {
	if c, err := r.Cookie(SignInCookie); err == nil && len(c.Value) == 43 && signInChallenge.MatchString(c.Value) {
		return c.Value, false
	}
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", false
	}
	return base64.RawURLEncoding.EncodeToString(b[:]), true
}

func bindingHash(secret string) string {
	sum := sha256.Sum256([]byte("privasys-signin-binding/v1\n" + secret))
	return hex.EncodeToString(sum[:])
}

// boundSession is the insights session a request names, when the request
// carries the cookie of the browser that opened it.
func boundSession(ss *SessionStore, r *http.Request) (*AuthSession, bool) {
	s, ok := ss.Get(r.URL.Query().Get("session_id"))
	if !ok || s.ClientID != clients.InsightsClientID || s.SignInBinding == "" {
		return nil, false
	}
	c, err := r.Cookie(SignInCookie)
	if err != nil || subtle.ConstantTimeCompare([]byte(bindingHash(c.Value)), []byte(s.SignInBinding)) != 1 {
		return nil, false
	}
	return s, true
}

// HandleSignInPage serves GET /signin.
func HandleSignInPage(reg *clients.Registry, ss *SessionStore, issuerURL string) http.HandlerFunc {
	page := site.Render(signInPageHTML)
	return func(w http.ResponseWriter, r *http.Request) {
		var nb [16]byte
		if _, err := rand.Read(nb[:]); err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		cspNonce := base64.RawStdEncoding.EncodeToString(nb[:])
		w.Header().Set("Content-Security-Policy",
			"script-src 'self' 'nonce-"+cspNonce+"'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		render := func(status int, fields map[string]string) {
			out := bytes.Replace(page, []byte("__CSP_NONCE__"), []byte(cspNonce), 1)
			for k, v := range fields {
				out = bytes.ReplaceAll(out, []byte(k), []byte(html.EscapeString(v)))
			}
			w.WriteHeader(status)
			w.Write(out)
		}
		empty := map[string]string{"__SESSION__": "", "__APP_NAME__": "", "__RETURN_HOST__": ""}
		req, err := checkSignInRequest(reg, r.URL.Query())
		if err != nil {
			log.Printf("signin: refused from %s: %v", caller.Address(r), err)
			empty["__ERROR__"] = err.Error()
			render(http.StatusBadRequest, empty)
			return
		}
		client, err := reg.Get(clients.InsightsClientID)
		if err != nil {
			empty["__ERROR__"] = "this sign-in is not available"
			render(http.StatusServiceUnavailable, empty)
			return
		}
		secret, fresh := signInBinding(r)
		if secret == "" {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		sessionID := generateID()
		returnOrigin := "https://" + req.display.ReturnHost
		session := &AuthSession{
			SessionID:           sessionID,
			ClientID:            clients.InsightsClientID,
			RedirectURI:         req.redirectURI,
			Scope:               req.scope,
			State:               req.state,
			Nonce:               req.nonce,
			CodeChallenge:       req.challenge,
			CodeChallengeMethod: "S256",
			CreatedAt:           time.Now(),
			ExpiresAt:           time.Now().Add(5 * time.Minute),
			SignInBinding:       bindingHash(secret),
			Facts: RequestFacts{
				Page:      returnOrigin,
				UserAgent: callerAgent(r),
				Address:   caller.Address(r),
				Insights:  &req.display,
			},
		}
		qr := map[string]interface{}{
			"origin":     "privasys.id",
			"sessionId":  sessionID,
			"rpId":       "privasys.id",
			"clientId":   clients.InsightsClientID,
			"appName":    req.display.AppName,
			"brokerUrl":  client.RelayURLs()[0],
			"purpose":    "insights",
			"returnHost": req.display.ReturnHost,
		}
		qrJSON, _ := json.Marshal(qr)
		session.qrPayload = "https://privasys.id/scp?p=" + base64.RawURLEncoding.EncodeToString(qrJSON)
		ss.Create(session)
		if fresh {
			http.SetCookie(w, &http.Cookie{
				Name: SignInCookie, Value: secret, Path: "/",
				Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode,
			})
		}
		log.Printf("signin: insights sign-in %s for app %s, returning to %s, from %s",
			sessionID, req.display.AppID, req.display.ReturnHost, caller.Address(r))
		render(http.StatusOK, map[string]string{
			"__ERROR__":       "",
			"__SESSION__":     sessionID,
			"__APP_NAME__":    req.display.AppName,
			"__RETURN_HOST__": req.display.ReturnHost,
		})
	}
}

// HandleSignInSession serves GET /signin/session: what the frame needs to run
// the ceremony of a pending insights sign-in, to the browser that opened it.
func HandleSignInSession(ss *SessionStore, issuerURL string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		s, ok := boundSession(ss, r)
		if !ok || s.Authenticated || s.Facts.Insights == nil {
			errorResponse(w, http.StatusNotFound, "invalid_request", "This sign-in is not known here, or it is over")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"session_id":  s.SessionID,
			"client_id":   s.ClientID,
			"qr_payload":  s.qrPayload,
			"poll_url":    issuerURL + "/signin/status?session_id=" + url.QueryEscape(s.SessionID),
			"app_name":    s.Facts.Insights.AppName,
			"return_host": s.Facts.Insights.ReturnHost,
			"expires_in":  int(time.Until(s.ExpiresAt).Seconds()),
		})
	}
}

// HandleSignInStatus serves GET /signin/status: whether the insights sign-in
// is done, and then where the browser goes with its code.
func HandleSignInStatus(ss *SessionStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		s, ok := boundSession(ss, r)
		if !ok {
			errorResponse(w, http.StatusNotFound, "invalid_request", "This sign-in is not known here, or it is over")
			return
		}
		out := map[string]any{"authenticated": false}
		if s.Authenticated && s.AuthCode != "" {
			out["authenticated"] = true
			out["redirect"] = s.RedirectURI + "?code=" + url.QueryEscape(s.AuthCode) + "&state=" + url.QueryEscape(s.State)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(out)
	}
}

// issueInsightsTokens mints an insights sign-in's tokens: an access token for
// the one app it named, in the account's own subject, with no roles, no
// attributes and no session to renew; and an ID token for the client with
// nothing but who and when. No refresh token.
func issueInsightsTokens(w http.ResponseWriter, ac *AuthCode, issuer *tokens.Issuer) {
	appID, err := insightsAudience(ac.Scope)
	if err != nil {
		errorResponse(w, http.StatusBadRequest, "invalid_grant", "This sign-in has no app audience")
		return
	}
	access, err := issuer.IssueAccessTokenAsserted(ac.UserID, "app:"+appID, "", nil, nil,
		tokens.Asserted{AuthorizedParty: clients.InsightsClientID}, accessTokenTTL)
	if err != nil {
		log.Printf("token: insights access token: %v", err)
		errorResponse(w, http.StatusInternalServerError, "server_error", "Token issuance failed")
		return
	}
	id, err := issuer.IssueIDToken(tokens.IDTokenClaims{
		Subject:          ac.UserID,
		Audience:         clients.InsightsClientID,
		Nonce:            ac.Nonce,
		AuthTime:         ac.AuthTime,
		AMR:              ac.AMR,
		AttestationLevel: "verified",
	})
	if err != nil {
		log.Printf("token: insights ID token: %v", err)
		errorResponse(w, http.StatusInternalServerError, "server_error", "Token issuance failed")
		return
	}
	log.Printf("token: insights sign-in for app %s", appID)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"access_token": access,
		"token_type":   "Bearer",
		"expires_in":   int(accessTokenTTL.Seconds()),
		"id_token":     id,
		"scope":        ac.Scope,
	})
}
