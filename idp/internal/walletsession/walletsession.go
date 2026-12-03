// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

// Package walletsession holds which routes a wallet session is for.
package walletsession

import (
	"context"
	"net/http"
	"strings"
)

// Prefix starts every wallet session token.
const Prefix = "pws_"

// signInRoutes are the routes of the session of a sign-in.
var signInRoutes = func() *http.ServeMux {
	m := http.NewServeMux()
	for _, p := range []string{
		"POST /sessions/encauth",
		"PUT /sessions/{sid}/encauth",
		"POST /push-token",
		"POST /push-token/bind",
		"PUT /recovery/identity-key",
		"POST /spend/consents",
	} {
		m.Handle(p, http.NotFoundHandler())
	}
	return m
}()

type signInKey struct{}

// FromSignIn reports whether the request is authenticated by the session of a
// sign-in.
func FromSignIn(ctx context.Context) bool {
	v, _ := ctx.Value(signInKey{}).(bool)
	return v
}

// Guard keeps the session of a sign-in to signInRoutes.
func Guard(next http.Handler, isSignIn func(token string) bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, h := range r.Header.Values("Authorization") {
			_, token, ok := strings.Cut(h, "wallet:")
			if !ok || !isSignIn(strings.TrimSpace(token)) {
				continue
			}
			if _, pattern := signInRoutes.Handler(r); pattern == "" {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"error":"invalid or expired wallet session"}`))
				return
			}
			r = r.WithContext(context.WithValue(r.Context(), signInKey{}, true))
		}
		next.ServeHTTP(w, r)
	})
}
