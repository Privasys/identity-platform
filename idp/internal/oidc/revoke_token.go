// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package oidc

import (
	"log"
	"net/http"

	"github.com/Privasys/idp/internal/clients"
	"github.com/Privasys/idp/internal/store"
)

// RevokeTokenPath is the token revocation endpoint (RFC 7009).
const RevokeTokenPath = "/session/revoke-token"

const revokeTokenMaxBodyBytes = 8 << 10

// HandleRevokeToken ends one refresh token, which is one browser's sign-in:
//
//	POST /session/revoke-token  token, token_type_hint, client_id, client_secret
//
// The client authenticates as it does for a refresh. The answer is 200 with
// no body, the same for a live token, an unknown one and another client's,
// which is left alone.
//
// Only the refresh token goes. The session row (sid), its frame keys, the
// wallet's app approvals and the consents to spend stay: every browser of the
// account shares them for this client, and POST /sessions/{sid}/revoke is
// what ends them all. An access token already issued works until it expires
// (accessTokenTTL); none can be renewed from this sign-in.
func HandleRevokeToken(reg *clients.Registry, db *store.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		r.Body = http.MaxBytesReader(w, r.Body, revokeTokenMaxBodyBytes)
		if err := r.ParseForm(); err != nil {
			errorResponse(w, http.StatusBadRequest, "invalid_request", "Cannot parse form")
			return
		}
		// The body only: a token in a URL is not accepted.
		token := r.PostForm.Get("token")
		clientID, clientSecret := r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
		if clientID == "" {
			if id, secret, ok := r.BasicAuth(); ok {
				clientID, clientSecret = id, secret
			}
		}
		if token == "" {
			errorResponse(w, http.StatusBadRequest, "invalid_request", "token required")
			return
		}
		ok, err := reg.VerifySecret(clientID, clientSecret)
		if err != nil {
			errorResponse(w, http.StatusBadRequest, "invalid_client", "Unknown client")
			return
		}
		if !ok {
			errorResponse(w, http.StatusUnauthorized, "invalid_client", "Invalid client credentials")
			return
		}
		if err := db.DeleteRefreshToken(hashRefreshToken(token), clientID); err != nil {
			log.Printf("revoke-token: could not delete a token of client=%s: %v", clientID, err)
			errorResponse(w, http.StatusServiceUnavailable, "temporarily_unavailable", "try again")
			return
		}
		w.WriteHeader(http.StatusOK)
	}
}
