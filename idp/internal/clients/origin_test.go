// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package clients

import "testing"

func TestCanonicalOrigin(t *testing.T) {
	for _, ok := range []string{
		"https://shop.example", "https://shop.example:8443", "https://xn--bcher-kva.example",
		"http://localhost:3000", "http://localhost", "http://127.0.0.1:5173", "https://localhost:3000",
	} {
		if got, err := CanonicalOrigin(ok); err != nil || got != ok {
			t.Errorf("%s: refused (%v)", ok, err)
		}
	}
	for _, bad := range []string{
		"", "shop.example", "https://Shop.example", "https://shop.example/", "https://shop.example/path",
		"https://shop.example:443", "http://shop.example", "http://localhost:80", "https://shop.example.",
		"https://user@shop.example", "https://shop.example?x=1", "https://shop.example#f", "https://bücher.example",
		"https://192.0.2.1", "https://[::1]:3000", "null", "file:///etc", "javascript:alert(1)", "https://shop.example:0443",
		"http://127.0.0.2:3000", "https:shop.example",
	} {
		if _, err := CanonicalOrigin(bad); err == nil {
			t.Errorf("%q: accepted", bad)
		}
	}
}

func TestOriginClient(t *testing.T) {
	c, err := originClient("origin:https://shop.example")
	if err != nil {
		t.Fatal(err)
	}
	if !c.Origin || c.ClientName != "shop.example" || c.Sector != "origin:https://shop.example" || c.Platform ||
		c.BillableRP || len(c.RedirectURIs) != 0 || c.ClientSecret != "" {
		t.Fatalf("%+v", c)
	}
	if !c.AcceptsOrigin("https://shop.example") || c.AcceptsOrigin("https://evil.example") || c.AcceptsOrigin("https://a.shop.example") {
		t.Fatal("origins")
	}
	if len(c.RequiredAttributes) != 2 || c.RequiredAttributes[0] != "email" || c.RequiredAttributes[1] != "name" {
		t.Fatalf("attributes %v", c.RequiredAttributes)
	}
	if _, err := originClient("origin:https://Shop.example"); err == nil {
		t.Fatal("a second spelling of an origin made a client")
	}
}

func TestSiteOf(t *testing.T) {
	for in, want := range map[string]OriginSite{
		"origin:https://shop.example":          {Domain: "shop.example", Host: "shop.example"},
		"origin:https://login.bank.co.uk":      {Domain: "bank.co.uk", Host: "login.bank.co.uk"},
		"origin:https://a.b.github.io:8443":    {Domain: "b.github.io", Host: "a.b.github.io:8443"},
		"origin:http://localhost:3000":         {Domain: "localhost", Host: "localhost:3000", Development: true},
		"origin:https://xn--bcher-kva.example": {Domain: "xn--bcher-kva.example", Host: "xn--bcher-kva.example"},
	} {
		c, err := originClient(in)
		if err != nil {
			t.Fatal(err)
		}
		if got, ok := SiteOf(c); !ok || got != want {
			t.Errorf("%s: %+v", in, got)
		}
	}
	if _, ok := SiteOf(&Client{ClientID: "site", AllowedOrigins: []string{"https://x.example"}}); ok {
		t.Fatal("a registered client has no origin site")
	}
}
