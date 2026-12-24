// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package oidc

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Privasys/idp/internal/clients"
	"github.com/Privasys/idp/internal/tokens"
)

const shop = "origin:https://shop.example"

func originQuery(id, parent string) url.Values {
	// As the sign-in frame asks (sdk/src/frame-host/ceremony.ts): response_mode=json.
	return url.Values{"client_id": {id}, "parent_origin": {parent}, "scope": {"openid email"}, "response_mode": {"json"}}
}

// A site with no registered client signs in through the frame, for the exact
// origin its id names.
func TestOriginClientSignsInAsItsOrigin(t *testing.T) {
	e := newRequestEnv(t)
	code, id := e.authorize(originQuery(shop, "https://shop.example"), nil)
	if code != http.StatusOK || id == "" {
		t.Fatalf("authorize: %d", code)
	}
	code, out := e.request(id)
	site, _ := out["origin_site"].(map[string]any)
	if code != http.StatusOK || out["client_name"] != "shop.example" || site["domain"] != "shop.example" || site["development"] != false {
		t.Fatalf("request: %d %v", code, out)
	}
	// Without a response mode too: json is the only one, and the default.
	noMode := originQuery(shop, "https://shop.example")
	noMode.Del("response_mode")
	if code, _ := e.authorize(noMode, nil); code != http.StatusOK {
		t.Fatalf("no response mode: %d", code)
	}
	if code, id := e.authorize(originQuery("origin:http://localhost:3000", "http://localhost:3000"), nil); code != http.StatusOK {
		t.Fatalf("localhost: %d", code)
	} else if _, out := e.request(id); out["origin_site"].(map[string]any)["development"] != true {
		t.Fatalf("localhost is no development site: %v", out["origin_site"])
	}
	// A registered client states no origin site.
	_, rid := e.authorize(nil, nil)
	if _, out := e.request(rid); out["origin_site"] != nil {
		t.Fatalf("registered client: %v", out["origin_site"])
	}
}

func TestOriginClientRefusals(t *testing.T) {
	e := newRequestEnv(t)
	for name, c := range map[string]struct {
		q      url.Values
		change func(*http.Request)
	}{
		"another page":                {originQuery(shop, "https://evil.example"), nil},
		"a sub-domain page":           {originQuery(shop, "https://a.shop.example"), nil},
		"a second spelling":           {originQuery("origin:https://Shop.example", "https://Shop.example"), nil},
		"a trailing slash":            {originQuery("origin:https://shop.example/", "https://shop.example/"), nil},
		"the default port":            {originQuery("origin:https://shop.example:443", "https://shop.example:443"), nil},
		"plain http":                  {originQuery("origin:http://shop.example", "http://shop.example"), nil},
		"privasys.id itself":          {originQuery("origin:https://privasys.id", "https://privasys.id"), nil},
		"a redirect":                  {merge(originQuery(shop, "https://shop.example"), url.Values{"redirect_uri": {"https://shop.example/cb"}}), nil},
		"a response mode":             {merge(originQuery(shop, "https://shop.example"), url.Values{"response_mode": {"fragment"}}), nil},
		"form_post":                   {merge(originQuery(shop, "https://shop.example"), url.Values{"response_mode": {"form_post"}}), nil},
		"an empty response mode":      {merge(originQuery(shop, "https://shop.example"), url.Values{"response_mode": {""}}), nil},
		"two response modes":          {merge(originQuery(shop, "https://shop.example"), url.Values{"response_mode": {"json", "fragment"}}), nil},
		"no frame (no parent origin)": {originQuery(shop, ""), nil},
		"a cross-site caller":         {originQuery(shop, "https://shop.example"), func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") }},
		"apps to approve":             {merge(originQuery(shop, "https://shop.example"), url.Values{"app_hosts": {""}}), nil},
		"spend":                       {merge(originQuery(shop, "https://shop.example"), url.Values{"app_hosts": {"a.example"}, "sdk_pub": {"x"}, "spend": {""}}), nil},
		"a billing grant":             {merge(originQuery(shop, "https://shop.example"), url.Values{"billing_grant": {"g"}}), nil},
	} {
		if code, _ := e.authorize(c.q, c.change); code == http.StatusOK {
			t.Errorf("%s: accepted", name)
		}
	}
}

func merge(a, b url.Values) url.Values {
	for k, v := range b {
		a[k] = v
	}
	return a
}

func TestOriginClientLimit(t *testing.T) {
	e := newRequestEnv(t)
	q := originQuery("origin:https://busy.example", "https://busy.example")
	for i := 0; i < originSignInsPerMinute; i++ {
		if code, _ := e.authorize(q, nil); code != http.StatusOK {
			t.Fatalf("sign-in %d: %d", i, code)
		}
	}
	if code, _ := e.authorize(q, nil); code != http.StatusTooManyRequests {
		t.Fatalf("over the limit: %d", code)
	}
	// Another site is not held back by it.
	if code, _ := e.authorize(originQuery(shop, "https://shop.example"), nil); code != http.StatusOK {
		t.Fatalf("another site: %d", code)
	}
}

// An origin client is never registered, never on the device grant, and its
// tokens are for itself, in its own subjects.
func TestOriginClientIsNeverRegisteredAndOwnsItsTokens(t *testing.T) {
	e := newRequestEnv(t)
	if _, err := e.reg.RegisterWithID(shop, "Shop", []string{"https://shop.example/cb"}, "", []string{"email"}); err == nil {
		t.Fatal("an origin: id was registered")
	}
	c, err := e.reg.Get(shop)
	if err != nil || c.Sector != shop || c.Platform {
		t.Fatalf("%+v %v", c, err)
	}
	if got := ownClientAudience("privasys-platform", shop, nil); got != shop {
		t.Fatalf("audience %s", got)
	}
	r, _ := http.NewRequest("POST", "/device_authorization", strings.NewReader(url.Values{
		"client_id": {shop}, "scope": {"openid"}, "code_challenge": {"c"},
	}.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if code, _ := e.do(r); code == http.StatusOK {
		t.Fatal("the device grant took an origin client")
	}
	_ = clients.OriginClientPrefix
}

// An origin client redeems its code at /token as a public client, and its
// tokens carry the person's id for that site only (its own sector), on the
// code grant and on refresh alike.
func TestOriginClientRedeemsItsCodeInItsOwnSubject(t *testing.T) {
	reg, db, iss := newSignInEnv(t)
	if _, err := db.Exec("INSERT OR IGNORE INTO users (user_id) VALUES ('acct-1')"); err != nil {
		t.Fatal(err)
	}
	codes := NewCodeStore()
	h := HandleToken(reg, codes, NewDeviceStore(), NewSessionStore(), iss, db, nil, nil)
	authCode := codes.Create(&AuthCode{ClientID: shop, UserID: "acct-1", Scope: "openid offline_access email",
		CodeChallenge: testPKCEChallenge, CodeChallengeMethod: "S256", AuthTime: time.Now(),
		AMR: []string{"webauthn"}, Attributes: map[string]string{"email": "a@example.org"}})
	form := url.Values{"grant_type": {"authorization_code"}, "code": {authCode}, "client_id": {shop}, "code_verifier": {testPKCEVerifier}}
	code, body := postForm(t, h, "/token", form)
	if code != http.StatusOK {
		t.Fatalf("token: %d %v", code, body)
	}
	// An origin client is on the subject root: its subject is the v2 one,
	// never the derivation root's, never the account id.
	want := iss.SubjectFor("acct-1", reg.SectorOf(shop))
	if want == "" || want == "acct-1" || want == iss.SubjectFor("acct-1", reg.SectorOf("origin:https://other.example")) || want == iss.SubjectFor("acct-1", shop) {
		t.Fatalf("not a per-site subject on the subject root: %s", want)
	}
	claims, err := iss.VerifyAccessTokenFor(body["access_token"].(string), func(aud string) bool { return aud == shop })
	if err != nil {
		t.Fatal(err)
	}
	if claims["sub"] != want || claims["typ"] != "at+jwt" {
		t.Fatalf("claims %v", claims)
	}
	// Refresh: the same subject, never the account id.
	rt, _ := body["refresh_token"].(string)
	if rt == "" {
		t.Fatal("no refresh token")
	}
	code, body = postForm(t, h, "/token", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}, "client_id": {shop}})
	if code != http.StatusOK {
		t.Fatalf("refresh: %d %v", code, body)
	}
	claims, err = iss.VerifyAccessTokenFor(body["access_token"].(string), func(aud string) bool { return aud == shop })
	if err != nil || claims["sub"] != want {
		t.Fatalf("refresh claims %v %v", claims, err)
	}
	// Another site cannot redeem it, and a secret is never accepted.
	other := codes.Create(&AuthCode{ClientID: shop, UserID: "acct-1", Scope: "openid", CodeChallenge: testPKCEChallenge, CodeChallengeMethod: "S256", AuthTime: time.Now()})
	if code, _ := postForm(t, h, "/token", url.Values{"grant_type": {"authorization_code"}, "code": {other}, "client_id": {"origin:https://other.example"}, "code_verifier": {testPKCEVerifier}}); code == http.StatusOK {
		t.Fatal("another site redeemed the code")
	}
	if ok, _ := reg.VerifySecret(shop, "a-secret"); ok {
		t.Fatal("a secret was accepted")
	}
	if _, err := reg.VerifySecret("origin:https://Shop.example", ""); err == nil {
		t.Fatal("a non-canonical origin id")
	}
	// On the subject root; an origin id that is not one is unusable (no
	// subject, so no token), never the shared sector and its account id.
	if reg.SectorOf(shop) != tokens.SectorOnSubjectRoot(shop) || reg.SectorOf("origin:http://shop.example") != tokens.UnusableSector {
		t.Fatal("sector")
	}
	if iss.SubjectFor("acct-1", reg.SectorOf("origin:http://shop.example")) != "" {
		t.Fatal("an unusable origin id gave a subject")
	}
}
