// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

// Package f5test is a stand-in Attribute Verifier for tests: a dual-signing
// issuer and holder keys that build presentations. Tests only; nothing in the server imports it.
package f5test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"testing"
	"time"

	"github.com/Privasys/idp/internal/f5/jose"
	"github.com/Privasys/idp/internal/f5/sdjwt"
)

// VCT and Typ match package present (not imported, to keep this package a
// leaf).
const (
	VCT = "https://vct.privasys.org/verified-attributes/v1"
	Typ = "dc+sd-jwt"
)

type key struct {
	kid, alg string
	pub      any
	sign     func([]byte) ([]byte, error)
}

func (k *key) Kid() string                       { return k.kid }
func (k *key) Alg() string                       { return k.alg }
func (k *key) SignRaw(in []byte) ([]byte, error) { return k.sign(in) }

// Verifier is the stand-in.
type Verifier struct {
	t      *testing.T
	ES     *key
	ML     *key
	ecPriv *ecdsa.PrivateKey
	mlPub  *mldsa.PublicKey
}

// New starts a stand-in verifier.
func New(t *testing.T) *Verifier {
	t.Helper()
	ek, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	mk, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	v := &Verifier{t: t, ecPriv: ek, mlPub: mk.PublicKey()}
	v.ES = &key{"es-kid-1", jose.AlgES256, &ek.PublicKey, func(in []byte) ([]byte, error) { return jose.SignES256Raw(ek, in) }}
	v.ML = &key{"ml-kid-1", jose.AlgMLDSA65, mk.PublicKey(), func(in []byte) ([]byte, error) { return mk.Sign(nil, in, nil) }}
	return v
}

// Issuer is the stand-in's issuer origin.
func (v *Verifier) Issuer() string { return "https://verifier.test" }

// JWKS is the pair as the verifier publishes it.
func (v *Verifier) JWKS() string {
	ec := jose.ECJWK(&v.ecPriv.PublicKey)
	ec.Kid = v.ES.kid
	ml := jose.JWK{Kty: "AKP", Alg: jose.AlgMLDSA65, Pub: jose.B64(v.mlPub.Bytes()), Kid: v.ML.kid}
	b, _ := json.Marshal(map[string]any{"keys": []jose.JWK{ec, ml}})
	return string(b)
}

// Pins is the pin string for the pair (5.4.3 and 5.4.4).
func (v *Verifier) Pins() string {
	der, _ := x509.MarshalPKIXPublicKey(&v.ecPriv.PublicKey)
	a := sha256.Sum256(der)
	b := sha256.Sum256(v.mlPub.Bytes())
	return fmt.Sprintf("es256=%s,mldsa65=%s", hex.EncodeToString(a[:]), hex.EncodeToString(b[:]))
}

// Holder is a phone holder key.
type Holder struct {
	JWK  jose.JWK
	Alg  string
	sign func([]byte) ([]byte, error)
}

// ECHolder makes a P-256 holder key.
func ECHolder(t *testing.T) *Holder {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	return &Holder{jose.ECJWK(&k.PublicKey), jose.AlgES256, func(in []byte) ([]byte, error) { return jose.SignES256Raw(k, in) }}
}

// MLHolder makes an ML-DSA-65 holder key.
func MLHolder(t *testing.T) *Holder {
	k, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	return &Holder{jose.JWK{Kty: "AKP", Alg: jose.AlgMLDSA65, Pub: jose.B64(k.PublicKey().Bytes())}, jose.AlgMLDSA65,
		func(in []byte) ([]byte, error) { return k.Sign(nil, in, nil) }}
}

// MLHolderFromSeed makes the ML-DSA-65 holder key of a fixed 32-byte seed
// (FIPS 204 ξ), so a test pins one public key.
func MLHolderFromSeed(t *testing.T, seed []byte) *Holder {
	t.Helper()
	k, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
	if err != nil {
		t.Fatal(err)
	}
	return &Holder{jose.JWK{Kty: "AKP", Alg: jose.AlgMLDSA65, Pub: jose.B64(k.PublicKey().Bytes())}, jose.AlgMLDSA65,
		func(in []byte) ([]byte, error) { return k.Sign(nil, in, nil) }}
}

// KBJWT returns a presentation's KB-JWT.
func KBJWT(t *testing.T, raw []byte) string {
	t.Helper()
	var g map[string]any
	if err := json.Unmarshal(raw, &g); err != nil {
		t.Fatal(err)
	}
	sigs, _ := g["signatures"].([]any)
	first, _ := sigs[0].(map[string]any)
	hdr, _ := first["header"].(map[string]any)
	kb, _ := hdr["kb_jwt"].(string)
	if kb == "" {
		t.Fatal("f5test: the presentation has no kb_jwt")
	}
	return kb
}

// WithKBJWT returns the presentation with its KB-JWT replaced by kb.
func WithKBJWT(t *testing.T, raw []byte, kb string) []byte {
	t.Helper()
	var g map[string]any
	if err := json.Unmarshal(raw, &g); err != nil {
		t.Fatal(err)
	}
	sigs, _ := g["signatures"].([]any)
	first, _ := sigs[0].(map[string]any)
	hdr, _ := first["header"].(map[string]any)
	hdr["kb_jwt"] = kb
	out, err := json.Marshal(g)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// Thumbprint is the holder key's RFC 7638 thumbprint.
func (h *Holder) Thumbprint() string {
	tp, _ := h.JWK.Thumbprint()
	return tp
}

// Credential is one issued credential.
type Credential struct {
	G *jose.General
}

// Issue issues a credential for h carrying attrs.
func (v *Verifier) Issue(h *Holder, attrs map[string]string) *Credential {
	v.t.Helper()
	jwkRaw, _ := json.Marshal(h.JWK)
	var jwk map[string]any
	json.Unmarshal(jwkRaw, &jwk)
	now := time.Now()
	plain := map[string]any{
		"iss": v.Issuer(), "vct": VCT,
		"iat": now.Truncate(24 * time.Hour).Unix(), "exp": now.Add(365 * 24 * time.Hour).Unix(),
		"cnf": map[string]any{"jwk": jwk},
	}
	sel := map[string]any{}
	for k, val := range attrs {
		sel[k] = map[string]any{"value": val, "method": "proven", "source": "test"}
	}
	g, err := sdjwt.Issue(Typ, plain, sel, []jose.RawSigner{v.ES, v.ML})
	if err != nil {
		v.t.Fatal(err)
	}
	return &Credential{G: g}
}

// KB is a KB-JWT's claims; Present fills sd_hash unless SDHash is set.
type KB struct {
	Aud, Nonce string
	Iat        time.Time
	SDHash     string
}

// Present builds a presentation of c by h disclosing names, with a KB-JWT.
func Present(t *testing.T, c *Credential, h *Holder, names []string, kb KB) []byte {
	t.Helper()
	g := *c.G
	g.Signatures = append([]jose.GeneralSignature(nil), c.G.Signatures...)
	first := g.Signatures[0]
	all, _ := first.Header["disclosures"].([]string)
	var kept []string
	for _, d := range all {
		raw, _ := jose.UnB64(d)
		var arr []any
		json.Unmarshal(raw, &arr)
		for _, n := range names {
			if arr[1] == n {
				kept = append(kept, d)
			}
		}
	}
	sort.Strings(kept)
	first.Header = map[string]any{}
	if len(kept) > 0 {
		first.Header["disclosures"] = kept
	}
	in := first.Protected + "." + g.Payload + "." + first.Signature + "~"
	for _, d := range kept {
		in += d + "~"
	}
	sum := sha256.Sum256([]byte(in))
	sd := jose.B64(sum[:])
	if kb.SDHash != "" {
		sd = kb.SDHash
	}
	hdr, _ := json.Marshal(jose.Header{Alg: h.Alg, Typ: sdjwt.TypKB})
	body, _ := jose.Canonical(map[string]any{"aud": kb.Aud, "nonce": kb.Nonce, "iat": kb.Iat.Unix(), "sd_hash": sd})
	input := jose.B64(hdr) + "." + jose.B64(body)
	sig, err := h.sign([]byte(input))
	if err != nil {
		t.Fatal(err)
	}
	first.Header["kb_jwt"] = input + "." + jose.B64(sig)
	g.Signatures[0] = first
	raw, _ := json.Marshal(g)
	return raw
}
