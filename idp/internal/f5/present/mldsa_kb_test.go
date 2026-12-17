// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package present

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Privasys/idp/internal/f5/f5test"
	"github.com/Privasys/idp/internal/f5/jose"
)

// The wallet's ML-DSA-65 holder key: cnf.jwk {kty:"AKP", alg:"ML-DSA-65",
// pub}, a KB-JWT with header {alg:"ML-DSA-65", typ:"kb+jwt"} and a pure
// FIPS 204 signature (empty context) of 3309 bytes, base64url.

const mldsa65SigSize = 3309

var walletSeed = bytes.Repeat([]byte{0x5a}, 32)

func mlKB(t *testing.T) (*Config, *f5test.Holder, []byte, string) {
	t.Helper()
	v := f5test.New(t)
	cfg, err := Load(v.Issuer(), v.JWKS(), v.Pins())
	if err != nil {
		t.Fatal(err)
	}
	h := f5test.MLHolderFromSeed(t, walletSeed)
	c := v.Issue(h, map[string]string{"email": "a@example.org", "name": "A"})
	raw := f5test.Present(t, c, h, []string{"email"}, kb())
	if _, err := cfg.Verify(raw, want()); err != nil {
		t.Fatalf("the signed ML-DSA-65 KB-JWT is refused: %v", err)
	}
	return cfg, h, raw, f5test.KBJWT(t, raw)
}

func TestMLDSAKBJWTSigned(t *testing.T) {
	cfg, h, raw, kbjwt := mlKB(t)
	if h.JWK.Kty != "AKP" || h.JWK.Alg != "ML-DSA-65" {
		t.Fatalf("cnf.jwk is %+v", h.JWK)
	}
	pub, _ := jose.UnB64(h.JWK.Pub)
	if len(pub) != 1952 {
		t.Fatalf("the AKP pub is %d bytes", len(pub))
	}
	parts := strings.Split(kbjwt, ".")
	if len(parts) != 3 {
		t.Fatalf("the KB-JWT has %d parts", len(parts))
	}
	hdr, _ := jose.UnB64(parts[0])
	if string(hdr) != `{"alg":"ML-DSA-65","typ":"kb+jwt"}` {
		t.Fatalf("the KB-JWT header is %s", hdr)
	}
	sig, _ := jose.UnB64(parts[2])
	if len(sig) != mldsa65SigSize {
		t.Fatalf("the signature is %d bytes", len(sig))
	}
	p, err := cfg.Verify(raw, want())
	if err != nil || p.Thumbprint != h.Thumbprint() || p.HolderJWK.Kty != "AKP" {
		t.Fatalf("%+v %v", p, err)
	}
}

func TestMLDSAKBJWTTampered(t *testing.T) {
	cfg, _, raw, kbjwt := mlKB(t)
	parts := strings.Split(kbjwt, ".")
	sig, _ := jose.UnB64(parts[2])
	body, _ := jose.UnB64(parts[1])

	flipped := append([]byte(nil), sig...)
	flipped[len(flipped)/2] ^= 0x01

	var claims map[string]any
	json.Unmarshal(body, &claims)
	claims["nonce"] = "nonce-1x"
	otherBody, _ := jose.Canonical(claims)
	claims["nonce"] = "nonce-1"
	claims["aud"] = "app-2"
	otherAud, _ := jose.Canonical(claims)

	es256Hdr := jose.B64([]byte(`{"alg":"ES256","typ":"kb+jwt"}`))
	noTypHdr := jose.B64([]byte(`{"alg":"ML-DSA-65"}`))

	cases := map[string]string{
		"one bit of the signature":     parts[0] + "." + parts[1] + "." + jose.B64(flipped),
		"the signature short one byte": parts[0] + "." + parts[1] + "." + jose.B64(sig[:len(sig)-1]),
		"the signature one byte long":  parts[0] + "." + parts[1] + "." + jose.B64(append(append([]byte(nil), sig...), 0)),
		"no signature":                 parts[0] + "." + parts[1] + ".",
		"the nonce after signing":      parts[0] + "." + jose.B64(otherBody) + "." + parts[2],
		"the audience after signing":   parts[0] + "." + jose.B64(otherAud) + "." + parts[2],
		"the header's alg to ES256":    es256Hdr + "." + parts[1] + "." + parts[2],
		"the header's typ dropped":     noTypHdr + "." + parts[1] + "." + parts[2],
	}
	for name, kb := range cases {
		if _, err := cfg.Verify(f5test.WithKBJWT(t, raw, kb), want()); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// Untouched, the same presentation still passes: the refusals are the tampering's.
	if _, err := cfg.Verify(f5test.WithKBJWT(t, raw, kbjwt), want()); err != nil {
		t.Fatalf("the untouched KB-JWT: %v", err)
	}
}

func TestMLDSAKBJWTByAnotherKey(t *testing.T) {
	v := f5test.New(t)
	cfg, err := Load(v.Issuer(), v.JWKS(), v.Pins())
	if err != nil {
		t.Fatal(err)
	}
	h := f5test.MLHolderFromSeed(t, walletSeed)
	c := v.Issue(h, map[string]string{"email": "a@example.org"})
	cases := map[string]*f5test.Holder{
		"another ML-DSA-65 key": f5test.MLHolderFromSeed(t, bytes.Repeat([]byte{0xa5}, 32)),
		"a P-256 key":           f5test.ECHolder(t),
	}
	for name, other := range cases {
		if _, err := cfg.Verify(f5test.Present(t, c, other, []string{"email"}, kb()), want()); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
