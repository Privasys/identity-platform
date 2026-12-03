// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package framekey

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

const issuer = "https://id.example.test"

type proof struct {
	header, claims map[string]any
	key            *ecdsa.PrivateKey
	tamper         func(string) string
}

func newKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func jwkOf(k *ecdsa.PrivateKey) map[string]any {
	b64 := base64.RawURLEncoding.EncodeToString
	return map[string]any{"kty": "EC", "crv": "P-256", "x": b64(k.X.FillBytes(make([]byte, 32))), "y": b64(k.Y.FillBytes(make([]byte, 32)))}
}

func good(t *testing.T, v *Verifier, k *ecdsa.PrivateKey) *proof {
	return &proof{
		key:    k,
		header: map[string]any{"typ": "dpop+jwt", "alg": "ES256", "jwk": jwkOf(k)},
		claims: map[string]any{"htm": "POST", "htu": issuer + "/token", "jti": rand.Text(), "iat": 1, "nonce": v.nonce(v.now())},
	}
}

func (p *proof) request(t *testing.T) *http.Request {
	t.Helper()
	part := func(m map[string]any) string {
		b, _ := json.Marshal(m)
		return base64.RawURLEncoding.EncodeToString(b)
	}
	in := part(p.header) + "." + part(p.claims)
	d := sha256.Sum256([]byte(in))
	r, s, err := ecdsa.Sign(rand.Reader, p.key, d[:])
	if err != nil {
		t.Fatal(err)
	}
	jws := in + "." + base64.RawURLEncoding.EncodeToString(append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...))
	if p.tamper != nil {
		jws = p.tamper(jws)
	}
	req := httptest.NewRequest("POST", issuer+"/token?x=1", nil)
	req.Header.Set(Header, jws)
	return req
}

func TestAProofNamesItsKey(t *testing.T) {
	v := New(issuer+"/", []byte("secret"))
	k := newKey(t)
	a, err := v.Verify(good(t, v, k).request(t), Expect{})
	if err != nil {
		t.Fatal(err)
	}
	b, err := v.Verify(good(t, v, k).request(t), Expect{})
	if err != nil || a != b || len(a) != 43 {
		t.Fatalf("thumbprints %q %q (%v)", a, b, err)
	}
	if c, _ := v.Verify(good(t, v, newKey(t)).request(t), Expect{}); c == a || c == "" {
		t.Fatalf("another key has thumbprint %q", c)
	}
	if _, err := v.Verify(httptest.NewRequest("POST", issuer+"/token", nil), Expect{}); !errors.Is(err, ErrNoProof) {
		t.Fatalf("no proof: %v", err)
	}
	// The browser's clock does not matter: iat is 1 in every proof here.
}

func TestAProofIsRefusedUnlessItIsForThisRequest(t *testing.T) {
	v := New(issuer, []byte("secret"))
	other := newKey(t)
	for name, change := range map[string]func(*proof){
		"typ":                 func(p *proof) { p.header["typ"] = "JWT" },
		"alg":                 func(p *proof) { p.header["alg"] = "none" },
		"another key's jwk":   func(p *proof) { p.header["jwk"] = jwkOf(other) },
		"a private key":       func(p *proof) { p.header["jwk"].(map[string]any)["d"] = "AA" },
		"a key off the curve": func(p *proof) { p.header["jwk"].(map[string]any)["y"] = strings.Repeat("A", 43) },
		"another method":      func(p *proof) { p.claims["htm"] = "GET" },
		"another path":        func(p *proof) { p.claims["htu"] = issuer + "/authorize" },
		"another host":        func(p *proof) { p.claims["htu"] = "https://evil.example.test/token" },
		"no jti":              func(p *proof) { delete(p.claims, "jti") },
		"a long jti":          func(p *proof) { p.claims["jti"] = strings.Repeat("a", 129) },
		"a token not asked":   func(p *proof) { p.claims["ath"] = hashOf([]byte("t")) },
		"an SDK key":          func(p *proof) { p.claims["spk"] = hashOf([]byte("k")) },
		"a changed signature": func(p *proof) { p.tamper = func(s string) string { return s[:len(s)-4] + "AAAA" } },
		"four parts":          func(p *proof) { p.tamper = func(s string) string { return s + ".x" } },
	} {
		p := good(t, v, newKey(t))
		change(p)
		if _, err := v.Verify(p.request(t), Expect{}); !errors.Is(err, ErrProof) {
			t.Errorf("%s: %v, want ErrProof", name, err)
		}
	}
	two := good(t, v, newKey(t)).request(t)
	two.Header.Add(Header, two.Header.Get(Header))
	if _, err := v.Verify(two, Expect{}); !errors.Is(err, ErrProof) {
		t.Errorf("two proofs: %v", err)
	}

	// Bound to the access token and the SDK key when they are expected.
	want := Expect{AccessToken: "token", SDKPub: []byte("pub")}
	p := good(t, v, newKey(t))
	if _, err := v.Verify(p.request(t), want); !errors.Is(err, ErrProof) {
		t.Errorf("a proof bound to nothing: %v", err)
	}
	p.claims["ath"], p.claims["spk"] = hashOf([]byte("token")), hashOf([]byte("other"))
	if _, err := v.Verify(p.request(t), want); !errors.Is(err, ErrProof) {
		t.Errorf("a proof for another SDK key: %v", err)
	}
	p.claims["spk"] = hashOf([]byte("pub"))
	if _, err := v.Verify(p.request(t), want); err != nil {
		t.Errorf("a proof bound to both: %v", err)
	}
}

func TestTheTimeIsTheServersOwn(t *testing.T) {
	v := New(issuer, []byte("secret"))
	start := time.Now()
	v.now = func() time.Time { return start }
	nonce := v.nonce(start)
	for after, ok := range map[time.Duration]bool{
		0: true, nonceTTL - 2*time.Second: true, nonceTTL + time.Second: false, 48 * time.Hour: false, -time.Minute: false,
	} {
		v.now = func() time.Time { return start.Add(after) }
		p := good(t, v, newKey(t))
		p.claims["nonce"] = nonce
		_, err := v.Verify(p.request(t), Expect{})
		if ok && err != nil || !ok && !errors.Is(err, ErrNonce) {
			t.Errorf("%v after the nonce: %v", after, err)
		}
	}
	v.now = func() time.Time { return start }
	for name, n := range map[string]any{
		"none": nil, "empty": "", "not base64": "*", "short": "AAAA",
		"another server's": New(issuer, []byte("other")).nonce(start),
	} {
		p := good(t, v, newKey(t))
		p.claims["nonce"] = n
		if _, err := v.Verify(p.request(t), Expect{}); !errors.Is(err, ErrNonce) {
			t.Errorf("nonce %s: %v", name, err)
		}
	}
	// What SetNonce gives is current.
	rec := httptest.NewRecorder()
	v.SetNonce(rec)
	if !v.nonceCurrent(rec.Header().Get(NonceHeader)) {
		t.Error("the nonce of an answer is not current")
	}
}

func TestAProofIsAcceptedOnce(t *testing.T) {
	v := New(issuer, []byte("secret"))
	req := good(t, v, newKey(t)).request(t)
	var wg sync.WaitGroup
	var mu sync.Mutex
	accepted := 0
	for range 50 {
		wg.Go(func() {
			if _, err := v.Verify(req.Clone(t.Context()), Expect{}); err == nil {
				mu.Lock()
				accepted++
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	if accepted != 1 {
		t.Fatalf("accepted %d times", accepted)
	}
	// It is remembered for longer than its nonce can be current.
	start := time.Now()
	v.now = func() time.Time { return start.Add(nonceTTL - time.Second) }
	if _, err := v.Verify(req, Expect{}); err == nil {
		t.Fatal("accepted again while its nonce was current")
	}
	// And then forgotten.
	v.now = func() time.Time { return start.Add(2 * nonceTTL) }
	_, _ = v.Verify(good(t, v, newKey(t)).request(t), Expect{})
	if len(v.seen) != 1 {
		t.Fatalf("%d proofs remembered, want the last one", len(v.seen))
	}
}

func TestSameOrigin(t *testing.T) {
	for _, c := range []struct {
		origin, site string
		want         bool
	}{
		{"", "", true}, {"", "same-origin", true}, {issuer, "same-origin", true}, {issuer, "", true},
		{"https://site.example.test", "", false}, {"https://site.example.test", "same-origin", false},
		{"", "cross-site", false}, {"", "same-site", false}, {"", "none", false}, {"null", "", false},
	} {
		r := httptest.NewRequest("POST", issuer+"/token", nil)
		if c.origin != "" {
			r.Header.Set("Origin", c.origin)
		}
		if c.site != "" {
			r.Header.Set("Sec-Fetch-Site", c.site)
		}
		if got := SameOrigin(r, issuer+"/"); got != c.want {
			t.Errorf("Origin %q, Sec-Fetch-Site %q: %t", c.origin, c.site, got)
		}
	}
}
