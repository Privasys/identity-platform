// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/Privasys/idp/internal/walletsession"
)

// The guard keeps a sign-in's wallet session to a list of routes. In
// idp-v0.3.175 two routes the wallet calls during a sign-in were missing from
// it: every presentation was refused, and no reach handle was made. The
// guard's own test could not see it, because it never met the server's
// routes. This one sends each call a wallet makes during a sign-in through
// the guard and a mux with exactly the routes main.go registers.

// routesOfMain are the patterns main.go registers on its mux.
func routesOfMain(t *testing.T) []string {
	t.Helper()
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, m := range regexp.MustCompile(`mux\.Handle(?:Func)?\("([A-Z]+ /[^"]*)"`).FindAllStringSubmatch(string(src), -1) {
		out = append(out, m[1])
	}
	if len(out) < 100 {
		t.Fatalf("read %d routes from main.go: the registration changed shape", len(out))
	}
	return out
}

// walletSignInCalls are the requests a wallet makes with the session of a
// sign-in (wallet/src/services: sign-in-finish.ts, sign-in-presentation.ts,
// notified-sign-in.ts, push-registration.ts, enc-auth.ts, spend consent).
// A new one is added here and to the guard together.
var walletSignInCalls = []struct{ method, path string }{
	{"POST", "/sessions/encauth"},
	{"PUT", "/sessions/sid-1/encauth"},
	{"POST", "/push-token"},
	{"POST", "/push-token/bind"},
	{"PUT", "/recovery/identity-key"},
	{"POST", "/spend/consents"},
	{"POST", "/session/presentation"},
	{"POST", "/wallet/reach-handle"},
}

func TestASignInsWalletSessionReachesEveryRouteTheWalletCalls(t *testing.T) {
	mux := http.NewServeMux()
	reached := ""
	for _, p := range routesOfMain(t) {
		mux.HandleFunc(p, func(w http.ResponseWriter, r *http.Request) {
			reached = r.Pattern
			w.WriteHeader(http.StatusNoContent)
		})
	}
	guarded := walletsession.Guard(mux, func(token string) (string, bool) {
		return "client-1", token == "pws_sign-in"
	})
	do := func(method, path, token string) (int, string) {
		reached = ""
		r := httptest.NewRequest(method, path, strings.NewReader("{}"))
		r.Header.Set("Authorization", "Bearer wallet:"+token)
		rec := httptest.NewRecorder()
		guarded.ServeHTTP(rec, r)
		return rec.Code, reached
	}
	seen := map[string]bool{}
	for _, c := range walletSignInCalls {
		code, pattern := do(c.method, c.path, "pws_sign-in")
		if code != http.StatusNoContent || pattern == "" {
			t.Errorf("%s %s with a sign-in's session: %d (route %q)", c.method, c.path, code, pattern)
		}
		seen[pattern] = true
	}
	// Every route the guard lets a sign-in's session call is one the server
	// has, and one the list above exercises.
	for _, p := range walletsession.SignInRoutes() {
		if !seen[p] {
			t.Errorf("the guard allows %q, which no call above reached: it is not a route of main.go, or the list is behind", p)
		}
	}
	// A sign-in's session is refused everywhere else, and a full session is not.
	for _, c := range []struct{ method, path string }{
		{"GET", "/guardians"},
		{"DELETE", "/wallet/reach-handles"},
		{"PUT", "/recovery/backup"},
	} {
		if code, _ := do(c.method, c.path, "pws_sign-in"); code != http.StatusUnauthorized {
			t.Errorf("%s %s with a sign-in's session: %d, want 401", c.method, c.path, code)
		}
		if code, pattern := do(c.method, c.path, "pws_full"); code != http.StatusNoContent {
			t.Errorf("%s %s with a full session: %d (route %q)", c.method, c.path, code, pattern)
		}
	}
}
