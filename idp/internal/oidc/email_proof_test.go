// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package oidc

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"fmt"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/Privasys/idp/internal/tokens"
)

// An address is verified by a disclosure made for this sign-in: for its
// client, for the person as that client knows them, and for its session.
// One that is not is left out.
func TestAnAddressIsVerifiedByThisSignInsDisclosure(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err := tokens.SetAttributeVerifierJWKS(fmt.Sprintf(`{"keys":[{"kty":"EC","crv":"P-256","kid":"av1","x":"%s","y":"%s"}]}`,
		b64(key.X.FillBytes(make([]byte, 32))), b64(key.Y.FillBytes(make([]byte, 32))))); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tokens.SetAttributeVerifierJWKS("") }()

	for _, sector := range []string{"", "privasys-cli"} {
		e := newIDP(t, "off", "")
		if err := pinV1Sector(e.db, "privasys-cli", sector); err != nil {
			t.Fatal(err)
		}
		subject := e.iss.SubjectFor("acct-1", sector)
		for name, c := range map[string]struct {
			sub, nonce, session string
			want                bool
		}{
			"this sign-in":       {subject, "sess-1", "sess-1", true},
			"another person":     {e.iss.SubjectFor("acct-2", sector), "sess-1", "sess-1", false},
			"another session":    {subject, "sess-2", "sess-1", false},
			"no ceremony at all": {subject, "", "", false},
		} {
			tok := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{
				"aud": "privasys-cli", "sub": c.sub, "nonce": c.nonce, "vct": tokens.AttributeDisclosureVCT,
				"claim": "email", "value": "ann@example.com", "method": "proven", "exp": time.Now().Add(time.Minute).Unix(),
			})
			tok.Header["kid"], tok.Header["typ"] = "av1", "dc+sd-jwt"
			jws, err := tok.SignedString(key)
			if err != nil {
				t.Fatal(err)
			}
			code := e.codes.Create(&AuthCode{
				ClientID: "privasys-cli", RedirectURI: "http://127.0.0.1/callback", UserID: "acct-1", Scope: "openid email",
				CodeChallenge: testPKCEChallenge, CodeChallengeMethod: "S256", AuthTime: time.Now(), SessionID: c.session,
				Attributes: map[string]string{"email": "ann@example.com", emailProofAttribute: jws + "~"},
			})
			status, body := e.browser().token(url.Values{
				"grant_type": {"authorization_code"}, "client_id": {"privasys-cli"}, "code": {code},
				"code_verifier": {testPKCEVerifier}, "redirect_uri": {"http://127.0.0.1/callback"},
			}, false)
			if status != http.StatusOK {
				t.Fatalf("%s: %d %v", name, status, body)
			}
			// An address the disclosure does not prove is not released at all
			// (verified.go): a verifiable attribute only ever reaches the app
			// verified.
			claims := claimsOf(t, body["id_token"].(string))
			if _, has := claims["email"]; has != c.want || (c.want && claims["email"] != "ann@example.com") {
				t.Fatalf("sector %q, %s: email %v, want released=%t", sector, name, claims["email"], c.want)
			}
			if got, _ := claims["email_verified"].(bool); got != c.want {
				t.Errorf("sector %q, %s: email_verified %t, want %t", sector, name, got, c.want)
			}
		}
	}
}
