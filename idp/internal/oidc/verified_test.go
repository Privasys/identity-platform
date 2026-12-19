// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package oidc

import (
	"log"
	"maps"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

// The four verifiable attributes reach an app only verified; every other
// attribute as before.
func TestReleaseVerifiable(t *testing.T) {
	plain := map[string]string{
		"email": "ann@example.com", "phone_number": "+447700900000", "address": `{"country":"GB"}`,
		"billing_country": "GB", "name": "Ann", "locale": "en-GB",
	}
	for name, c := range map[string]struct {
		ac    AuthCode
		proof func(string) bool
		want  map[string]string
	}{
		"the wallet's word alone": {
			want: map[string]string{"name": "Ann", "locale": "en-GB"},
		},
		"the provider's address": {
			ac:   AuthCode{EmailVerified: true, ProviderEmail: "ann@EXAMPLE.com"},
			want: map[string]string{"email": "ann@example.com", "name": "Ann", "locale": "en-GB"},
		},
		"the provider vouched for another address": {
			ac:   AuthCode{EmailVerified: true, ProviderEmail: "Ann@example.com"},
			want: map[string]string{"name": "Ann", "locale": "en-GB"},
		},
		"a provider that did not verify": {
			ac:   AuthCode{EmailVerified: false, ProviderEmail: "ann@example.com"},
			want: map[string]string{"name": "Ann", "locale": "en-GB"},
		},
		"the verifier's email proof": {
			proof: func(a string) bool { return a == "ann@example.com" },
			want:  map[string]string{"email": "ann@example.com", "name": "Ann", "locale": "en-GB"},
		},
		"a presentation": {
			ac: AuthCode{VPValues: map[string]string{"email": "ann@example.com", "phone_number": "+447700900000",
				"address": `{"country":"GB"}`, "billing_country": "GB"}},
			want: plain,
		},
	} {
		out := maps.Clone(plain)
		ac := c.ac
		releaseVerifiable(out, &ac, c.proof)
		if !maps.Equal(out, c.want) {
			t.Errorf("%s: %v, want %v", name, out, c.want)
		}
	}
}

// A presented value takes the place of the wallet's plain one, and only for a
// verifiable key.
func TestWithPresented(t *testing.T) {
	out := withPresented(
		map[string]string{"phone_number": "+440000000000", "name": "Ann"},
		map[string]string{"phone_number": "+447700900000", "name": "Mallory"}, "app-1")
	if out["phone_number"] != "+447700900000" || out["name"] != "Ann" {
		t.Fatalf("%v", out)
	}
	ac := &AuthCode{VPValues: map[string]string{"phone_number": "+447700900000"}}
	releaseVerifiable(out, ac, nil)
	if out["phone_number"] != "+447700900000" {
		t.Fatalf("the presented value was not released: %v", out)
	}
}

// End to end at the token endpoint: an unproven phone number and address are
// left out of the tokens and userinfo; presented ones arrive with the
// presentation's values.
func TestTokensCarryOnlyVerifiedValues(t *testing.T) {
	e := newIDP(t, "off", "")
	if _, err := e.reg.SetRequiredAttributes("privasys-cli", []string{"email", "phone_number", "billing_country", "name"}); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		vp   map[string]string
		want map[string]any
	}{
		"unproven":  {nil, map[string]any{"name": "Ann"}},
		"presented": {map[string]string{"phone_number": "+447700900000", "billing_country": "GB"}, map[string]any{"name": "Ann", "phone_number": "+447700900000", "billing_country": "GB"}},
	} {
		code := e.codes.Create(&AuthCode{
			ClientID: "privasys-cli", RedirectURI: "http://127.0.0.1/callback", UserID: "acct-1",
			Scope: "openid email phone address profile", CodeChallenge: testPKCEChallenge, CodeChallengeMethod: "S256",
			AuthTime: time.Now(), VPValues: c.vp,
			Attributes: map[string]string{"email": "ann@example.com", "phone_number": "+440000000000", "billing_country": "FR", "name": "Ann"},
		})
		status, body := e.browser().token(url.Values{
			"grant_type": {"authorization_code"}, "client_id": {"privasys-cli"}, "code": {code},
			"code_verifier": {testPKCEVerifier}, "redirect_uri": {"http://127.0.0.1/callback"},
		}, false)
		if status != http.StatusOK {
			t.Fatalf("%s: %d %v", name, status, body)
		}
		access := claimsOf(t, body["access_token"].(string))
		for _, k := range []string{"email", "email_verified", "phone_number", "billing_country", "name"} {
			if access[k] != c.want[k] && !(k == "email_verified" && access[k] == nil && c.want["email"] == nil) {
				t.Errorf("%s: access token %s = %v, want %v", name, k, access[k], c.want[k])
			}
		}
		id := claimsOf(t, body["id_token"].(string))
		if _, has := id["email"]; has {
			t.Errorf("%s: an unproven address in the ID token: %v", name, id["email"])
		}
	}
}

// Only a proven claim verifies; an observed one is left out; an unknown
// method refuses the presentation.
func TestClaimStringsMethods(t *testing.T) {
	got, err := claimStrings(map[string]any{
		"email":        map[string]any{"value": "ann@example.com", "method": "proven", "source": "privasys_mail"},
		"phone_number": map[string]any{"value": "+447700900000", "method": "observed", "source": "github"},
		"address":      map[string]any{"value": map[string]any{"country": "GB"}, "method": "proven", "source": "card_bank"},
	})
	if err != nil || len(got) != 2 || got["email"] != "ann@example.com" || got["address"] != `{"country":"GB"}` {
		t.Fatalf("%v %v", got, err)
	}
	for name, v := range map[string]any{
		"an unknown method": map[string]any{"value": "x", "method": "trusted"},
		"no method":         map[string]any{"value": "x"},
		"no value":          map[string]any{"method": "proven"},
		"a bare value":      "x",
	} {
		if _, err := claimStrings(map[string]any{"email": v}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// A withheld attribute is logged by name and reason, never by value.
func TestWithheldLogsNoValue(t *testing.T) {
	var buf strings.Builder
	log.SetOutput(&buf)
	defer log.SetOutput(os.Stderr)
	out := map[string]string{"email": "secret.person@example.org"}
	releaseVerifiable(out, &AuthCode{ClientID: "origin:https://shop.example", VPValues: map[string]string{"email": "other@example.org"}}, nil)
	got := buf.String()
	if _, kept := out["email"]; kept || strings.Contains(got, "secret.person") || strings.Contains(got, "other@") ||
		!strings.Contains(got, "email withheld from client origin:https://shop.example") || !strings.Contains(got, "the presentation's value differs, no email_proof") {
		t.Fatalf("kept %v, log %q", out, got)
	}
}
