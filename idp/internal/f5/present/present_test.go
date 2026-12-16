// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package present

import (
	"testing"
	"time"

	"github.com/Privasys/idp/internal/f5/f5test"
)

func setup(t *testing.T) (*f5test.Verifier, *Config) {
	v := f5test.New(t)
	cfg, err := Load(v.Issuer(), v.JWKS(), v.Pins())
	if err != nil {
		t.Fatal(err)
	}
	return v, cfg
}

func want() Expect {
	return Expect{Aud: "app-1", Nonce: "nonce-1", Requested: []string{"email", "name"}, Now: time.Now()}
}

func kb() f5test.KB { return f5test.KB{Aud: "app-1", Nonce: "nonce-1", Iat: time.Now()} }

func TestPresentationAccepted(t *testing.T) {
	v, cfg := setup(t)
	for name, h := range map[string]*f5test.Holder{"P-256": f5test.ECHolder(t), "ML-DSA-65": f5test.MLHolder(t)} {
		c := v.Issue(h, map[string]string{"email": "a@example.org", "name": "A", "phone": "+44"})
		raw := f5test.Present(t, c, h, []string{"email"}, kb())
		p, err := cfg.Verify(raw, want())
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if p.Thumbprint != h.Thumbprint() || len(p.Disclosed) != 1 || p.Disclosed[0] != "email" {
			t.Fatalf("%s: %+v", name, p)
		}
	}
}

func TestPresentationRefusals(t *testing.T) {
	v, cfg := setup(t)
	h := f5test.ECHolder(t)
	c := v.Issue(h, map[string]string{"email": "a@example.org", "name": "A", "phone": "+44"})
	cases := map[string]struct {
		raw  []byte
		want Expect
	}{
		"another nonce (another sign-in)": {f5test.Present(t, c, h, []string{"email"}, f5test.KB{Aud: "app-1", Nonce: "nonce-2", Iat: time.Now()}), want()},
		"another audience":                {f5test.Present(t, c, h, []string{"email"}, f5test.KB{Aud: "app-2", Nonce: "nonce-1", Iat: time.Now()}), want()},
		"old KB-JWT":                      {f5test.Present(t, c, h, []string{"email"}, f5test.KB{Aud: "app-1", Nonce: "nonce-1", Iat: time.Now().Add(-10 * time.Minute)}), want()},
		"sd_hash over other disclosures":  {f5test.Present(t, c, h, []string{"email"}, f5test.KB{Aud: "app-1", Nonce: "nonce-1", Iat: time.Now(), SDHash: "AAAA"}), want()},
		"discloses what was not asked":    {f5test.Present(t, c, h, []string{"email", "phone"}, kb()), want()},
		"discloses nothing":               {f5test.Present(t, c, h, nil, kb()), want()},
		"KB-JWT by another key":           {f5test.Present(t, c, f5test.ECHolder(t), []string{"email"}, kb()), want()},
	}
	for name, tc := range cases {
		if _, err := cfg.Verify(tc.raw, tc.want); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestLoad(t *testing.T) {
	v := f5test.New(t)
	if c, err := Load("", "", ""); c != nil || err != nil {
		t.Fatal("empty settings must be dormant")
	}
	if _, err := Load(v.Issuer(), v.JWKS(), ""); err == nil {
		t.Fatal("JWKS without pins accepted")
	}
	other := f5test.New(t)
	if _, err := Load(v.Issuer(), v.JWKS(), other.Pins()); err == nil {
		t.Fatal("a pair that does not match its pins accepted")
	}
	if _, err := Load("http://x.example", v.JWKS(), v.Pins()); err == nil {
		t.Fatal("http issuer accepted")
	}
	if _, err := Load(v.Issuer()+"/path", v.JWKS(), v.Pins()); err == nil {
		t.Fatal("issuer with a path accepted")
	}
}

func TestDormantRefuses(t *testing.T) {
	var cfg *Config
	if _, err := cfg.Verify([]byte("{}"), want()); err == nil {
		t.Fatal("dormant path accepted a presentation")
	}
}

func TestOtherIssuerRefused(t *testing.T) {
	v := f5test.New(t)
	cfg, err := Load("https://another-verifier.test", v.JWKS(), v.Pins()) // pinned pair right, issuer another
	if err != nil {
		t.Fatal(err)
	}
	h := f5test.ECHolder(t)
	c := v.Issue(h, map[string]string{"email": "a@example.org"})
	if _, err := cfg.Verify(f5test.Present(t, c, h, []string{"email"}, kb()), want()); err == nil {
		t.Fatal("a credential from another issuer was accepted")
	}
}
