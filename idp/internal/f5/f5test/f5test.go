// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

// Package f5test is a stand-in Attribute Verifier for tests: a dual-signing
// issuer, a status list served over TLS, and holder keys that build
// presentations. Tests only; nothing in the server imports it.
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
	"net/http"
	"net/http/httptest"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/Privasys/idp/internal/f5/jose"
	"github.com/Privasys/idp/internal/f5/sdjwt"
	"github.com/Privasys/idp/internal/f5/statuslist"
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
	Server *httptest.Server
	ES     *key
	ML     *key
	ecPriv *ecdsa.PrivateKey
	mlPub  *mldsa.PublicKey

	mu    sync.Mutex
	List  *statuslist.List
	Dev   bool // serve the list marked dev
	Hits  int
	Other *ecdsa.PrivateKey // when set, the list is signed by this key instead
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
	v.Server = httptest.NewTLSServer(http.HandlerFunc(v.serve))
	t.Cleanup(v.Server.Close)
	l, err := statuslist.New(v.ListURI())
	if err != nil {
		t.Fatal(err)
	}
	v.List = l
	return v
}

// Issuer is the stand-in's issuer origin.
func (v *Verifier) Issuer() string { return v.Server.URL }

// ListURI is its one status list.
func (v *Verifier) ListURI() string { return v.Server.URL + "/status/i1/0" }

func (v *Verifier) serve(w http.ResponseWriter, r *http.Request) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.Hits++
	if r.URL.Path != "/status/i1/0" {
		http.NotFound(w, r)
		return
	}
	var signer jose.RawSigner = v.ES
	if v.Other != nil {
		o := v.Other
		signer = &key{v.ES.kid, jose.AlgES256, &o.PublicKey, func(in []byte) ([]byte, error) { return jose.SignES256Raw(o, in) }}
	}
	now := time.Now()
	var tok string
	var err error
	if v.Dev {
		var p statuslist.Payload
		p.Sub, p.Iat, p.Exp, p.TTL, p.Dev = v.ListURI(), now.Unix(), now.Add(time.Hour).Unix(), 3600, true
		p.StatusList.Bits = 1
		p.StatusList.Lst, _ = statuslist.Encode(make([]byte, statuslist.Size/8))
		tok, err = jose.SignCompact(signer, statuslist.Typ, p)
	} else {
		tok, err = v.List.Token(signer, now)
	}
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	w.Header().Set("Content-Type", statuslist.MediaType)
	w.Write([]byte(tok))
}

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

// Thumbprint is the holder key's RFC 7638 thumbprint.
func (h *Holder) Thumbprint() string {
	tp, _ := h.JWK.Thumbprint()
	return tp
}

// Credential is one issued credential.
type Credential struct {
	G   *jose.General
	Idx int
}

// Issue issues a credential for h carrying attrs, with a fresh status index.
func (v *Verifier) Issue(h *Holder, attrs map[string]string) *Credential {
	v.t.Helper()
	idx, err := v.List.Allocate()
	if err != nil {
		v.t.Fatal(err)
	}
	jwkRaw, _ := json.Marshal(h.JWK)
	var jwk map[string]any
	json.Unmarshal(jwkRaw, &jwk)
	now := time.Now()
	plain := map[string]any{
		"iss": v.Issuer(), "vct": VCT,
		"iat": now.Truncate(24 * time.Hour).Unix(), "exp": now.Add(365 * 24 * time.Hour).Unix(),
		"cnf":    map[string]any{"jwk": jwk},
		"status": map[string]any{"status_list": map[string]any{"idx": idx, "uri": v.ListURI()}},
	}
	sel := map[string]any{}
	for k, val := range attrs {
		sel[k] = map[string]any{"value": val, "method": "proven", "source": "test"}
	}
	g, err := sdjwt.Issue(Typ, plain, sel, []jose.RawSigner{v.ES, v.ML})
	if err != nil {
		v.t.Fatal(err)
	}
	return &Credential{G: g, Idx: idx}
}

// Revoke revokes c.
func (v *Verifier) Revoke(c *Credential) {
	if err := v.List.Revoke(c.Idx); err != nil {
		v.t.Fatal(err)
	}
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
