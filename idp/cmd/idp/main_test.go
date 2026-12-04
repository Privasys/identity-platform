// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package main

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Privasys/idp/internal/oidc"
)

// A page may call this server, except for what a sign-in request says.
func TestNoPageReadsASignInRequest(t *testing.T) {
	h := corsMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	for path, want := range map[string]string{
		"/session/status": "https://site.example", oidc.RequestPath: "",
	} {
		for _, method := range []string{http.MethodGet, http.MethodOptions} {
			r := httptest.NewRequest(method, path, nil)
			r.Header.Set("Origin", "https://site.example")
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, r)
			if got := rec.Header().Get("Access-Control-Allow-Origin"); got != want {
				t.Errorf("%s %s: allowed for %q, want %q", method, path, got, want)
			}
		}
	}
}
