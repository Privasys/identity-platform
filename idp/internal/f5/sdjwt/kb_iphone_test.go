// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package sdjwt

import (
	"crypto/sha256"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Privasys/idp/internal/f5/jose"
)

// testdata/mldsa65-kb-iphone.json is a KB-JWT signed in an iPhone's Secure
// Enclave by the wallet's ML-DSA-65 holder code (iOS 27.2.1, wallet 1.5.45
// build 515), with a throwaway key bound to nothing, and its cnf.jwk as the
// wallet builds it. Its sd_hash covers kbIPhoneSDHashInput, standing in for a
// presentation. It shows that the phone's signatures verify here byte for
// byte; the issuer half is covered by the Go-signed vectors in present.

const (
	kbIPhoneSDHashInput = "privasys-f5-interop-vector-1~"
	kbIPhoneIat         = 1797536648
)

type kbIPhoneVector struct {
	KBJWT string         `json:"kb_jwt"`
	JWK   map[string]any `json:"jwk"`
}

func loadKBIPhone(t *testing.T) kbIPhoneVector {
	t.Helper()
	raw, err := os.ReadFile("testdata/mldsa65-kb-iphone.json")
	if err != nil {
		t.Fatal(err)
	}
	var v kbIPhoneVector
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func kbIPhoneCredential(jwk map[string]any, kb string) *Credential {
	return &Credential{
		Claims:      map[string]any{"cnf": map[string]any{"jwk": jwk}},
		SDHashInput: kbIPhoneSDHashInput,
		KBJWT:       kb,
	}
}

func kbIPhoneCheck() KBCheck {
	return KBCheck{Aud: "app-1", Nonce: "nonce-1", Now: time.Unix(kbIPhoneIat, 0), Window: 2 * time.Minute}
}

func TestKBJWTFromIPhoneVerifies(t *testing.T) {
	v := loadKBIPhone(t)
	if v.JWK["kty"] != "AKP" || v.JWK["alg"] != "ML-DSA-65" {
		t.Fatalf("the vector's jwk is %v", v.JWK)
	}
	pub, _ := jose.UnB64(v.JWK["pub"].(string))
	parts := strings.Split(v.KBJWT, ".")
	if len(pub) != 1952 || len(parts) != 3 {
		t.Fatalf("pub %d bytes, %d parts", len(pub), len(parts))
	}
	hdr, _ := jose.UnB64(parts[0])
	sig, _ := jose.UnB64(parts[2])
	if string(hdr) != `{"alg":"ML-DSA-65","typ":"kb+jwt"}` || len(sig) != 3309 {
		t.Fatalf("header %s, signature %d bytes", hdr, len(sig))
	}
	sum := sha256.Sum256([]byte(kbIPhoneSDHashInput))
	if jose.B64(sum[:]) != "ei5f4WOre619G_QTRnyfwVZJrvk_zR7Gun3jfrNzK0Y" {
		t.Fatal("the pinned sd_hash input moved")
	}
	if err := VerifyKB(kbIPhoneCredential(v.JWK, v.KBJWT), kbIPhoneCheck()); err != nil {
		t.Fatalf("the iPhone's KB-JWT is refused: %v", err)
	}
}

func TestKBJWTFromIPhoneTampered(t *testing.T) {
	v := loadKBIPhone(t)
	parts := strings.Split(v.KBJWT, ".")
	sig, _ := jose.UnB64(parts[2])
	body, _ := jose.UnB64(parts[1])

	flipped := append([]byte(nil), sig...)
	flipped[len(flipped)/2] ^= 0x01
	var claims map[string]any
	if err := json.Unmarshal(body, &claims); err != nil {
		t.Fatal(err)
	}
	reclaim := func(k string, val any) string {
		c := map[string]any{}
		for kk, vv := range claims {
			c[kk] = vv
		}
		c[k] = val
		b, _ := json.Marshal(c)
		return jose.B64(b)
	}
	pub, _ := jose.UnB64(v.JWK["pub"].(string))
	otherPub := append([]byte(nil), pub...)
	otherPub[0] ^= 0x01
	otherJWK := map[string]any{"kty": "AKP", "alg": "ML-DSA-65", "pub": jose.B64(otherPub)}
	asES256 := map[string]any{"kty": "AKP", "alg": "ES256", "pub": v.JWK["pub"]}

	h, p, s := parts[0], parts[1], parts[2]
	cases := map[string]struct {
		jwk   map[string]any
		kb    string
		check KBCheck
	}{
		"one bit of the signature":     {v.JWK, h + "." + p + "." + jose.B64(flipped), kbIPhoneCheck()},
		"the signature short one byte": {v.JWK, h + "." + p + "." + jose.B64(sig[:len(sig)-1]), kbIPhoneCheck()},
		"the signature one byte long":  {v.JWK, h + "." + p + "." + jose.B64(append(append([]byte(nil), sig...), 0)), kbIPhoneCheck()},
		"no signature":                 {v.JWK, h + "." + p + ".", kbIPhoneCheck()},
		"the nonce after signing":      {v.JWK, h + "." + reclaim("nonce", "nonce-2") + "." + s, kbIPhoneCheck()},
		"the audience after signing":   {v.JWK, h + "." + reclaim("aud", "app-2") + "." + s, kbIPhoneCheck()},
		"the sd_hash after signing":    {v.JWK, h + "." + reclaim("sd_hash", "AAAA") + "." + s, kbIPhoneCheck()},
		"the header's alg to ES256":    {v.JWK, jose.B64([]byte(`{"alg":"ES256","typ":"kb+jwt"}`)) + "." + p + "." + s, kbIPhoneCheck()},
		"the header's typ dropped":     {v.JWK, jose.B64([]byte(`{"alg":"ML-DSA-65"}`)) + "." + p + "." + s, kbIPhoneCheck()},
		"another AKP key":              {otherJWK, v.KBJWT, kbIPhoneCheck()},
		"the AKP key labelled ES256":   {asES256, v.KBJWT, kbIPhoneCheck()},
		"for another sign-in's nonce":  {v.JWK, v.KBJWT, KBCheck{Aud: "app-1", Nonce: "nonce-2", Now: time.Unix(kbIPhoneIat, 0), Window: 2 * time.Minute}},
		"for another audience":         {v.JWK, v.KBJWT, KBCheck{Aud: "app-2", Nonce: "nonce-1", Now: time.Unix(kbIPhoneIat, 0), Window: 2 * time.Minute}},
		"replayed later":               {v.JWK, v.KBJWT, KBCheck{Aud: "app-1", Nonce: "nonce-1", Now: time.Unix(kbIPhoneIat, 0).Add(10 * time.Minute), Window: 2 * time.Minute}},
	}
	for name, tc := range cases {
		if err := VerifyKB(kbIPhoneCredential(tc.jwk, tc.kb), tc.check); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	other := kbIPhoneCredential(v.JWK, v.KBJWT)
	other.SDHashInput = "privasys-f5-interop-vector-2~"
	if err := VerifyKB(other, kbIPhoneCheck()); err == nil {
		t.Error("sd_hash over another presentation: accepted")
	}
	// Untouched, the same vector passes: each refusal is the tampering's.
	if err := VerifyKB(kbIPhoneCredential(v.JWK, h+"."+p+"."+s), kbIPhoneCheck()); err != nil {
		t.Fatalf("the untouched vector: %v", err)
	}
}
