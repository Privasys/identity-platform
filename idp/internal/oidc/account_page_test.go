// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package oidc

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
)

func cardCheck(ret string) *httptest.ResponseRecorder {
	q := url.Values{"hb": {strings.Repeat("h", 40)}, "code_challenge": {strings.Repeat("c", 43)}, "return": {ret}}
	w := httptest.NewRecorder()
	HandleAccountPage("https://api.example")(w, httptest.NewRequest("GET", "/account/card-check?"+q.Encode(), nil))
	return w
}

// The card check returns only to the wallet's own address.
func TestTheCardCheckRefusesAnyOtherReturnAddress(t *testing.T) {
	for _, ret := range []string{
		"javascript:alert(1)",
		"JavaScript:alert(1)",
		"data:text/html,<script>alert(1)</script>",
		"https://evil.example/card-check",
		"//evil.example",
		"PRIVASYS-WALLET://card-check",
		"Privasys-Wallet://card-check",
		"privasys-wallet://Card-Check",
		"privasys-wallet://card-check/x",
		"privasys-wallet://card-check?x=1",
		"privasys-wallet://card-check#x",
		"privasys-wallet-evil://card-check",
		"privasys-wallet://card-check\njavascript:alert(1)",
		"",
	} {
		w := cardCheck(ret)
		if w.Code != http.StatusBadRequest || strings.Contains(w.Body.String(), "<script") {
			t.Errorf("%q: %d", ret, w.Code)
		}
	}
	for _, ret := range []string{
		"privasys-wallet://card-check",
		"privasys-wallet-dev://card-check",
		"privasys-wallet-preview://card-check",
		"privasys-wallet-demo://card-check",
	} {
		if w := cardCheck(ret); w.Code != http.StatusOK {
			t.Errorf("%q: %d, want the page", ret, w.Code)
		}
	}
}

// The page's own script runs by a nonce of that answer, and nothing inline
// runs without it.
func TestTheAccountPageScriptRunsByANonceOfItsAnswer(t *testing.T) {
	csp := regexp.MustCompile(`^script-src 'self' 'nonce-([A-Za-z0-9+/]{22})'; object-src 'none'; base-uri 'none'$`)
	var seen string
	for _, path := range []string{"/account", "/account/card-check"} {
		w := httptest.NewRecorder()
		HandleAccountPage("https://api.example")(w, httptest.NewRequest("GET", path, nil))
		m := csp.FindStringSubmatch(w.Header().Get("Content-Security-Policy"))
		if w.Code != http.StatusOK || m == nil {
			t.Fatalf("%s: %d, policy %q", path, w.Code, w.Header().Get("Content-Security-Policy"))
		}
		body := w.Body.String()
		if !strings.Contains(body, `<script nonce="`+m[1]+`">`) || strings.Contains(body, "__CSP_NONCE__") {
			t.Fatalf("%s: the inline script does not carry the answer's nonce", path)
		}
		if strings.Count(body, "<script>") != 0 || m[1] == seen {
			t.Fatalf("%s: an inline script without a nonce, or a nonce used twice", path)
		}
		seen = m[1]
	}
}
