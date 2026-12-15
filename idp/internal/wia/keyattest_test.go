// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package wia

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/Privasys/idp/internal/store"
	"github.com/Privasys/idp/internal/tokens"
	"github.com/fxamacker/cbor/v2"
	"github.com/golang-jwt/jwt/v5"
)

type iosRig struct {
	t      *testing.T
	h      *Handler
	iss    *tokens.Issuer
	root   *testCA
	holder *ecdsa.PrivateKey
}

func newIOSRig(t *testing.T, mode string) *iosRig {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "idp.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	appKeys, err := NewAppAttestKeys(db.DB)
	if err != nil {
		t.Fatal(err)
	}
	iss, err := tokens.NewIssuer(filepath.Join(t.TempDir(), "wia-key.pem"), "https://privasys.id/wallet-provider")
	if err != nil {
		t.Fatal(err)
	}
	root := newCA(t, "test Apple root")
	users := map[string]string{"good": "user-1", "other": "user-2"}
	h := New(Config{
		Issuer: iss,
		Resolver: func(tok string) (string, bool) {
			u, ok := users[tok]
			return u, ok
		},
		Policy:        AttestPolicy{Mode: mode, AppleRootPEM: root.pem(), AppleTeamID: "TEAM123456", AppleBundleID: "org.privasys.wallet"},
		Shadow:        NewShadow(),
		AppAttestKeys: appKeys,
	})
	holder, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	return &iosRig{t: t, h: h, iss: iss, root: root, holder: holder}
}

// enrol enrols an iOS wallet for bearer and returns the App Attest key.
func (r *iosRig) enrol(bearer string, c iosCase) (int, *ecdsa.PrivateKey, string) {
	r.t.Helper()
	w := post(r.h.HandleChallenge, "/wia/challenge", bearer, nil)
	var out struct {
		Challenge string `json:"challenge"`
	}
	json.Unmarshal(w.Body.Bytes(), &out)
	challenge := decodeChallenge(r.t, out.Challenge)
	holderRaw := elliptic.Marshal(elliptic.P256(), r.holder.X, r.holder.Y)
	att, key := c.buildWithKey(r.t, r.root, challenge, holderRaw)
	hp, _ := holderPubB64(r.holder)
	w = post(r.h.HandleEnrol, "/wia/enrol", bearer, enrolRequest{
		Platform: "ios", HolderPub: hp, Challenge: out.Challenge,
		HolderSig: popSig(r.t, r.holder, challenge), Attestation: att, WalletVersion: "1.6.0",
	})
	return w.Code, key, att.KeyID
}

const testKeyHash = "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"

// assertion makes an App Attest assertion over (keyHash, cNonce).
func assertion(t *testing.T, key *ecdsa.PrivateKey, counter uint32, bundle, keyHash, cNonce string) string {
	t.Helper()
	rp := sha256.Sum256([]byte("TEAM123456." + bundle))
	ad := append(append([]byte{}, rp[:]...), 0x01)
	ad = binary.BigEndian.AppendUint32(ad, counter)
	cdh := sha256.Sum256(KeyAttestationClientData(keyHash, cNonce))
	nonce := sha256.Sum256(append(append([]byte{}, ad...), cdh[:]...))
	digest := sha256.Sum256(nonce[:])
	sig, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	enc, _ := cbor.Marshal(appAssertion{Signature: sig, AuthenticatorData: ad})
	return base64.StdEncoding.EncodeToString(enc)
}

func (r *iosRig) ask(bearer string, req keyAttestationRequest) (int, string) {
	w := post(r.h.HandleKeyAttestation, "/wia/key-attestation", bearer, req)
	var out struct {
		Statement string `json:"statement"`
	}
	json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out.Statement
}

func TestKeyAttestationStatement(t *testing.T) {
	r := newIOSRig(t, "strict")
	code, key, keyID := r.enrol("good", goodIOS())
	if code != 200 {
		t.Fatalf("enrol: %d", code)
	}
	code, stmt := r.ask("good", keyAttestationRequest{KeyID: keyID, Assertion: assertion(t, key, 1, "org.privasys.wallet", testKeyHash, "cn-1"), KeyHash: testKeyHash, CNonce: "cn-1"})
	if code != 200 {
		t.Fatalf("statement: %d", code)
	}
	// What the verifier checks (keyattest/ios.go): header exactly alg, kid,
	// typ; payload exactly key_hash, c_nonce, platform, iat; signed by the
	// wallet-provider key.
	parts := strings.Split(stmt, ".")
	hb, _ := base64.RawURLEncoding.DecodeString(parts[0])
	var hdr map[string]any
	json.Unmarshal(hb, &hdr)
	if len(hdr) != 3 || hdr["alg"] != "ES256" || hdr["typ"] != TypKeyAttestation || hdr["kid"] == "" {
		t.Fatalf("header %v", hdr)
	}
	claims := jwt.MapClaims{}
	if _, err := jwt.ParseWithClaims(stmt, claims, func(*jwt.Token) (any, error) { return r.iss.PublicKey(), nil }, jwt.WithValidMethods([]string{"ES256"})); err != nil {
		t.Fatal(err)
	}
	names := []string{}
	for k := range claims {
		names = append(names, k)
	}
	sort.Strings(names)
	if strings.Join(names, ",") != "c_nonce,iat,key_hash,platform" || claims["key_hash"] != testKeyHash || claims["c_nonce"] != "cn-1" || claims["platform"] != "ios" {
		t.Fatalf("claims %v", claims)
	}
	if iat, _ := claims["iat"].(float64); time.Since(time.Unix(int64(iat), 0)) > time.Minute {
		t.Fatal("iat is not now")
	}
}

func TestKeyAttestationRefusals(t *testing.T) {
	r := newIOSRig(t, "strict")
	_, key, keyID := r.enrol("good", goodIOS())
	ok := func(counter uint32, cn string) keyAttestationRequest {
		return keyAttestationRequest{KeyID: keyID, Assertion: assertion(t, key, counter, "org.privasys.wallet", testKeyHash, cn), KeyHash: testKeyHash, CNonce: cn}
	}
	if code, _ := r.ask("good", ok(5, "cn-1")); code != 200 {
		t.Fatalf("first: %d", code)
	}
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	cases := map[string]struct {
		bearer string
		req    keyAttestationRequest
		want   int
	}{
		"no wallet session":     {"", ok(6, "cn-2"), http.StatusUnauthorized},
		"another account":       {"other", ok(6, "cn-2"), http.StatusForbidden},
		"replayed counter":      {"good", ok(5, "cn-2"), http.StatusForbidden},
		"another key_hash":      {"good", func() keyAttestationRequest { q := ok(6, "cn-2"); q.KeyHash = strings.Repeat("A", 43); return q }(), http.StatusForbidden},
		"another c_nonce":       {"good", func() keyAttestationRequest { q := ok(6, "cn-2"); q.CNonce = "cn-3"; return q }(), http.StatusForbidden},
		"another app":           {"good", keyAttestationRequest{KeyID: keyID, Assertion: assertion(t, key, 6, "com.example.other", testKeyHash, "cn-2"), KeyHash: testKeyHash, CNonce: "cn-2"}, http.StatusForbidden},
		"signed by another key": {"good", keyAttestationRequest{KeyID: keyID, Assertion: assertion(t, other, 6, "org.privasys.wallet", testKeyHash, "cn-2"), KeyHash: testKeyHash, CNonce: "cn-2"}, http.StatusForbidden},
		"another key id": {"good", func() keyAttestationRequest {
			q := ok(6, "cn-2")
			q.KeyID = base64.StdEncoding.EncodeToString(make([]byte, 32))
			return q
		}(), http.StatusForbidden},
		"key_hash not a thumbprint": {"good", func() keyAttestationRequest { q := ok(6, "cn-2"); q.KeyHash = "short"; return q }(), http.StatusBadRequest},
	}
	for name, c := range cases {
		if code, _ := r.ask(c.bearer, c.req); code != c.want {
			t.Errorf("%s: %d, want %d", name, code, c.want)
		}
	}
}

func TestOnlyTheLatestKeyIsKept(t *testing.T) {
	r := newIOSRig(t, "strict")
	_, oldKey, oldID := r.enrol("good", goodIOS())
	_, newKey, newID := r.enrol("good", goodIOS())
	if code, _ := r.ask("good", keyAttestationRequest{KeyID: oldID, Assertion: assertion(t, oldKey, 1, "org.privasys.wallet", testKeyHash, "cn"), KeyHash: testKeyHash, CNonce: "cn"}); code != http.StatusForbidden {
		t.Fatalf("the previous key still works: %d", code)
	}
	if code, _ := r.ask("good", keyAttestationRequest{KeyID: newID, Assertion: assertion(t, newKey, 1, "org.privasys.wallet", testKeyHash, "cn"), KeyHash: testKeyHash, CNonce: "cn"}); code != 200 {
		t.Fatalf("the latest key: %d", code)
	}
}

func TestSoftModeRecordsOnlyStrictPassingKeys(t *testing.T) {
	r := newIOSRig(t, "soft")
	bad := goodIOS()
	bad.aaguid = []byte("appattestdevelop") // a development build: soft accepts it, strict would not
	code, key, keyID := r.enrol("good", bad)
	if code != 200 {
		t.Fatalf("soft enrol: %d", code)
	}
	if code, _ := r.ask("good", keyAttestationRequest{KeyID: keyID, Assertion: assertion(t, key, 1, "org.privasys.wallet", testKeyHash, "cn"), KeyHash: testKeyHash, CNonce: "cn"}); code != http.StatusForbidden {
		t.Fatalf("a key that fails the strict checks got a statement: %d", code)
	}
	_, key, keyID = r.enrol("good", goodIOS())
	if code, _ := r.ask("good", keyAttestationRequest{KeyID: keyID, Assertion: assertion(t, key, 1, "org.privasys.wallet", testKeyHash, "cn"), KeyHash: testKeyHash, CNonce: "cn"}); code != 200 {
		t.Fatalf("a strict-passing key in soft mode: %d", code)
	}
}

// The vector shared with the wallet: clientDataHash for key_hash
// "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs" and c_nonce "cn-1".
func TestKeyAttestationClientDataVector(t *testing.T) {
	sum := sha256.Sum256(KeyAttestationClientData(testKeyHash, "cn-1"))
	if got := hex.EncodeToString(sum[:]); got != "24d73d91e84807161da9798421dce70152694a1e3df6f25362e409c7d36e7343" {
		t.Fatalf("clientDataHash %s", got)
	}
}

// assertionWith makes an assertion whose authenticator data carries extra
// bytes after the 37-byte header (iOS 27's extension data), signed in full
// unless tamper changes them after signing.
func assertionWith(t *testing.T, key *ecdsa.PrivateKey, counter uint32, flags byte, extra []byte, tamper bool, keyHash, cNonce string) string {
	t.Helper()
	rp := sha256.Sum256([]byte("TEAM123456.org.privasys.wallet"))
	ad := append(append([]byte{}, rp[:]...), flags)
	ad = binary.BigEndian.AppendUint32(ad, counter)
	ad = append(ad, extra...)
	cdh := sha256.Sum256(KeyAttestationClientData(keyHash, cNonce))
	nonce := sha256.Sum256(append(append([]byte{}, ad...), cdh[:]...))
	digest := sha256.Sum256(nonce[:])
	sig, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	if tamper {
		ad[len(ad)-1] ^= 0xFF
	}
	enc, _ := cbor.Marshal(appAssertion{Signature: sig, AuthenticatorData: ad})
	return base64.StdEncoding.EncodeToString(enc)
}

// iOS 27 appends extension data after the header: accepted when signed,
// refused when changed, and bounded.
func TestKeyAttestationIOS27AuthenticatorData(t *testing.T) {
	r := newIOSRig(t, "strict")
	code, key, keyID := r.enrol("good", goodIOS())
	if code != 200 {
		t.Fatalf("enrol: %d", code)
	}
	ext := []byte{0xA1, 0x63, 'e', 'x', 't', 0x41, 0x01}
	ask := func(a string) int {
		c, _ := r.ask("good", keyAttestationRequest{KeyID: keyID, Assertion: a, KeyHash: testKeyHash, CNonce: "cn-1"})
		return c
	}
	if c := ask(assertionWith(t, key, 1, 0xC0, ext, true, testKeyHash, "cn-1")); c != 403 {
		t.Fatalf("changed extension data: %d", c)
	}
	if c := ask(assertionWith(t, key, 1, 0xC0, make([]byte, maxAssertionAuthData), false, testKeyHash, "cn-1")); c != 403 {
		t.Fatalf("over the bound: %d", c)
	}
	if c := ask(assertionWith(t, key, 1, 0x41, ext, false, testKeyHash, "cn-1")); c != 403 {
		t.Fatalf("extra bytes without ED: %d", c)
	}
	if c := ask(assertionWith(t, key, 1, 0xC0, nil, false, testKeyHash, "cn-1")); c != 403 {
		t.Fatalf("ED without extra bytes: %d", c)
	}
	short, _ := cbor.Marshal(appAssertion{Signature: []byte{1}, AuthenticatorData: make([]byte, 36)})
	if c := ask(base64.StdEncoding.EncodeToString(short)); c != 403 {
		t.Fatalf("under the header: %d", c)
	}
	if c := ask(assertionWith(t, key, 1, 0xC0, ext, false, testKeyHash, "cn-1")); c != 200 {
		t.Fatalf("signed extension data: %d", c)
	}
}
