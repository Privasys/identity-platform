// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package walletsession

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestGuard(t *testing.T) {
	var reached, fromSignIn bool
	var client string
	h := Guard(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		reached, fromSignIn, client = true, FromSignIn(r.Context()), SignInClient(r.Context())
	}), func(token string) (string, bool) { return "site", token == Prefix+"signin" })
	do := func(method, path, auth string) (bool, bool, int) {
		reached, fromSignIn, client = false, false, ""
		r := httptest.NewRequest(method, path, nil)
		if auth != "" {
			r.Header.Set("Authorization", auth)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		return reached, fromSignIn, rec.Code
	}
	const signIn, own = "Bearer wallet:" + Prefix + "signin", "Bearer wallet:" + Prefix + "own"
	for _, rt := range [][2]string{
		{"POST", "/sessions/encauth"}, {"PUT", "/sessions/abc/encauth"}, {"POST", "/push-token"},
		{"POST", "/push-token/bind"}, {"PUT", "/recovery/identity-key"}, {"POST", "/spend/consents"},
		// The sign-in's presentation and reach handle (each bound to its sign-in).
		{"POST", "/session/presentation"}, {"POST", "/wallet/reach-handle"},
	} {
		if ok, marked, _ := do(rt[0], rt[1], signIn); !ok || !marked || client != "site" {
			t.Errorf("%v: reached %t, marked %t, client %q", rt, ok, marked, client)
		}
	}
	for _, rt := range [][2]string{
		{"POST", "/api-keys"}, {"GET", "/api-keys"}, {"GET", "/sessions/me"}, {"DELETE", "/sessions/abc"},
		{"GET", "/sessions/abc/encauth"}, {"POST", "/recovery/phrase/regenerate"}, {"GET", "/recovery/backup"},
		{"PUT", "/recovery/identity-index"}, {"GET", "/devices"}, {"DELETE", "/devices"}, {"POST", "/account/delete"},
		{"GET", "/spend/consents"}, {"DELETE", "/spend/consents/x"}, {"POST", "/spend/token"},
		{"POST", "/fido2/vault-approval/begin"}, {"GET", "/push-token"}, {"GET", "/a-route-added-later"},
		{"PUT", "/sessions/encauth"}, {"POST", "/push-token/"}, {"POST", "/sessions/encauth/x"},
		{"DELETE", "/wallet/reach-handles"}, {"GET", "/session/presentation"}, {"POST", "/wallet/reach-handle/x"},
	} {
		if ok, _, code := do(rt[0], rt[1], signIn); ok || code != http.StatusUnauthorized {
			t.Errorf("%v: reached %t, status %d", rt, ok, code)
		}
		for _, auth := range []string{own, "Bearer a.b.c", ""} {
			if ok, marked, _ := do(rt[0], rt[1], auth); !ok || marked || client != "" {
				t.Errorf("%v with %q: reached %t, marked %t, client %q", rt, auth, ok, marked, client)
			}
		}
	}
}

// A sign-in's session acts only on sign-ins for its own client; other
// sessions are not limited here.
func TestForThisSignIn(t *testing.T) {
	ctx := context.Background()
	if !ForThisSignIn(ctx, "any") {
		t.Fatal("a session that is no sign-in's")
	}
	site := context.WithValue(ctx, signInKey{}, signIn{"origin:https://shop.example"})
	if !ForThisSignIn(site, "origin:https://shop.example") || ForThisSignIn(site, "origin:https://other.example") || ForThisSignIn(site, "") {
		t.Fatal("a sign-in's session")
	}
	if !ForThisSignIn(context.WithValue(ctx, signInKey{}, signIn{""}), "x") {
		t.Fatal("a sign-in whose client is not known here")
	}
}
