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

// signInPatterns are the routes of the session of a sign-in.
var signInPatterns = []string{
	"POST /sessions/encauth",
	"PUT /sessions/{sid}/encauth",
	"POST /push-token",
	"POST /push-token/bind",
	"PUT /recovery/identity-key",
	"POST /spend/consents",
	// The sign-in's own presentation and reach handle: each handler binds
	// the request to this sign-in (its account, and the client the
	// session was opened for, ForThisSignIn).
	"POST /session/presentation",
	"POST /wallet/reach-handle",
}

// SignInRoutes is a copy of the routes the session of a sign-in may call, as
// mux patterns: for the check that each is a route the server has.
func SignInRoutes() []string { return append([]string(nil), signInPatterns...) }

var signInRoutes = func() *http.ServeMux {
	m := http.NewServeMux()
	for _, p := range signInPatterns {
		m.Handle(p, http.NotFoundHandler())
	}
	return m
}()

type signInKey struct{}

type signIn struct{ client string }

// FromSignIn reports whether the request is authenticated by the session of a
// sign-in.
func FromSignIn(ctx context.Context) bool {
	_, ok := ctx.Value(signInKey{}).(signIn)
	return ok
}

// SignInClient is the client whose sign-in opened the session that
// authenticates the request, or "" when no sign-in did or its client is not
// known here.
func SignInClient(ctx context.Context) string {
	v, _ := ctx.Value(signInKey{}).(signIn)
	return v.client
}

// ForThisSignIn says whether the session that authenticates the request may
// act on a sign-in for client: any session that is not a sign-in's, and a
// sign-in's only for the client it was opened for (or one not known here).
func ForThisSignIn(ctx context.Context, client string) bool {
	v, ok := ctx.Value(signInKey{}).(signIn)
	return !ok || v.client == "" || v.client == client
}

// Guard keeps the session of a sign-in to signInRoutes. of says whether token
// is one, and which client it signed in to.
func Guard(next http.Handler, of func(token string) (client string, ok bool)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, h := range r.Header.Values("Authorization") {
			_, token, ok := strings.Cut(h, "wallet:")
			if !ok {
				continue
			}
			client, ok := of(strings.TrimSpace(token))
			if !ok {
				continue
			}
			if _, pattern := signInRoutes.Handler(r); pattern == "" {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"error":"invalid or expired wallet session"}`))
				return
			}
			// Handlers read the first header, so the first one counts.
			if !FromSignIn(r.Context()) {
				r = r.WithContext(context.WithValue(r.Context(), signInKey{}, signIn{client}))
			}
		}
		next.ServeHTTP(w, r)
	})
}
