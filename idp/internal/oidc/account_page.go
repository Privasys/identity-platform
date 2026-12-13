// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package oidc

import (
	"bytes"
	"crypto/rand"
	_ "embed"
	"encoding/base64"
	"net/http"
	"regexp"

	"github.com/Privasys/idp/internal/site"
)

//go:embed account_page.html
var accountPageHTML []byte

// cardCheckReturnRE is the only return address the card check accepts: the
// wallet's own scheme, one per build, and its card-check target.
var cardCheckReturnRE = regexp.MustCompile(`^privasys-wallet(-dev|-preview|-demo)?://card-check$`)

// HandleAccountPage serves privasys.id/account: the user's platform account
// and billing surface (acting-subject plan v2, part B). Not every user is a
// developer, so this lives beside the identity provider rather than in the
// developer portal: balance, this month's spend by app, the apps allowed to
// spend (with caps and revoke), top-up and membership, recent ledger. The
// page signs the user in with the hosted SDK and calls the management
// service's public account APIs with that bearer; nothing about money enters
// the IdP beyond the spend consents it already keeps.
//
// apiBase is the management-service origin the page calls (the platform's
// public API), substituted into the embedded page once at startup. The page's
// own script runs by a nonce made for each answer, so no other inline script
// and no javascript: address runs on it.
func HandleAccountPage(apiBase string) http.HandlerFunc {
	page := bytes.ReplaceAll(site.Render(accountPageHTML), []byte("__API_BASE__"), []byte(apiBase))
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if r.URL.Path == "/account/card-check" && r.URL.Query().Has("return") &&
			!cardCheckReturnRE.MatchString(r.URL.Query().Get("return")) {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.WriteHeader(http.StatusBadRequest)
			w.Write([]byte("This link cannot be used. Open the card check from Privasys Wallet.\n"))
			return
		}
		var b [16]byte
		if _, err := rand.Read(b[:]); err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		nonce := base64.RawStdEncoding.EncodeToString(b[:])
		w.Header().Set("Content-Security-Policy",
			"script-src 'self' 'nonce-"+nonce+"'; object-src 'none'; base-uri 'none'")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write(bytes.Replace(page, []byte("__CSP_NONCE__"), []byte(nonce), 1))
	}
}

//go:embed qr.js
var qrJS []byte

// HandleQRScript serves the self-contained QR encoder the account pages use
// to show a wallet link to a phone (the deletion confirm link).
func HandleQRScript(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Write(qrJS)
}
