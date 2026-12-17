// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package tokens

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func kidsOf(t *testing.T, iss *Issuer) []string {
	t.Helper()
	rec := httptest.NewRecorder()
	iss.HandleJWKS(rec, httptest.NewRequest("GET", "/jwks", nil))
	var set struct {
		Keys []struct{ Kid, Kty, Crv, X, Y string }
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &set); err != nil {
		t.Fatal(err)
	}
	var kids []string
	for _, k := range set.Keys {
		if k.Kty != "EC" || k.Crv != "P-256" || len(k.X) != 43 || len(k.Y) != 43 {
			t.Fatalf("published key %+v", k)
		}
		kids = append(kids, k.Kid)
	}
	return kids
}

func signedBy(pub *ecdsa.PublicKey, msg, sig []byte) bool {
	d := sha256.Sum256(msg)
	return len(sig) == 64 && ecdsa.Verify(pub, d[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:]))
}

// The voucher key is an additional key. Tokens, their kid and the subjects
// derived from the token key are the same with it and without it.
func TestTheVoucherKeyIsBesideTheTokenKey(t *testing.T) {
	dir := t.TempDir()
	keyPath, voucherPath := filepath.Join(dir, "key.pem"), filepath.Join(dir, "voucher.pem")
	without, err := NewIssuer(keyPath, "https://privasys.id")
	if err != nil {
		t.Fatal(err)
	}
	tokenKey, _ := os.ReadFile(keyPath)
	tokenKid := keyIDOf(without.PublicKey())
	if got := kidsOf(t, without); len(got) != 1 || got[0] != tokenKid {
		t.Fatalf("without a voucher key: %v", got)
	}
	if _, err := without.IssueEncAuthBind("sid", []byte{1}, []byte{4}, "client", ""); err != ErrNoVoucherKey {
		t.Fatalf("a statement without a voucher key: %v", err)
	}

	for _, first := range []bool{false, true} {
		iss, err := NewIssuer(keyPath, "https://privasys.id")
		if err != nil {
			t.Fatal(err)
		}
		voucherKid, err := iss.UseVoucherKey(voucherPath, first)
		if err != nil || voucherKid != keyIDOf(&iss.voucherKey.PublicKey) {
			t.Fatalf("kid %q: %v", voucherKid, err)
		}
		kids := kidsOf(t, iss)
		want := []string{tokenKid, voucherKid}
		signer := iss.PublicKey()
		if first {
			want = []string{voucherKid, tokenKid}
			signer = &iss.voucherKey.PublicKey
		}
		if strings.Join(kids, " ") != strings.Join(want, " ") || voucherKid == tokenKid {
			t.Fatalf("first=%t: published %v, want %v", first, kids, want)
		}
		// A runtime that takes the first key accepts what is signed now.
		sig, err := iss.SignVoucher([]byte("voucher"))
		if err != nil || !signedBy(signer, []byte("voucher"), sig) {
			t.Fatalf("first=%t: a voucher is not signed with the first published key (%v)", first, err)
		}
		if iss.SubjectFor("acct", "sector") != without.SubjectFor("acct", "sector") ||
			!bytes.Equal(iss.DeriveSecret("x"), without.DeriveSecret("x")) {
			t.Fatal("the voucher key changed what the token key derives")
		}
		tok, err := iss.IssueAccessToken("acct", "privasys-platform", nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		parsed, _, _ := jwt.NewParser().ParseUnverified(tok, jwt.MapClaims{})
		if parsed.Header["kid"] != tokenKid {
			t.Fatal("an access token is signed with another key than the token key")
		}
	}
	if now, _ := os.ReadFile(keyPath); !bytes.Equal(now, tokenKey) {
		t.Fatal("the token key file changed")
	}
	if _, err := without.UseVoucherKey(keyPath, false); err == nil {
		t.Fatal("the token key was accepted as the voucher key")
	}
	// Once it is first, a missing file stops the start.
	lost := filepath.Join(dir, "lost.pem")
	if _, err := without.UseVoucherKey(lost, true); err == nil {
		t.Fatal("a lost voucher key was replaced")
	}
	if _, err := os.Stat(lost); err == nil {
		t.Fatal("a key file was created in place of the lost one")
	}
}

func TestTheStatementSaysWhatItTiesAndIsNoBearer(t *testing.T) {
	dir := t.TempDir()
	iss, err := NewIssuer(filepath.Join(dir, "key.pem"), "https://id.example.test")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := iss.UseVoucherKey(filepath.Join(dir, "voucher.pem"), false); err != nil {
		t.Fatal(err)
	}
	payload, sdkPub := []byte("payload"), []byte("sdk pub")
	stmt, err := iss.IssueEncAuthBind("sid-1", payload, sdkPub, "site-client", "https://site.example.test")
	if err != nil {
		t.Fatal(err)
	}
	claims := jwt.MapClaims{}
	tok, err := jwt.ParseWithClaims(stmt, claims, func(*jwt.Token) (any, error) { return &iss.voucherKey.PublicKey, nil })
	if err != nil {
		t.Fatal(err)
	}
	if tok.Header["typ"] != EncAuthBindTyp || tok.Header["kid"] != keyIDOf(&iss.voucherKey.PublicKey) {
		t.Fatalf("header %v", tok.Header)
	}
	hash := func(b []byte) string { h := sha256.Sum256(b); return base64.RawURLEncoding.EncodeToString(h[:]) }
	if claims["iss"] != "https://id.example.test" || claims["aud"] != EncAuthBindAudience || claims["sid"] != "sid-1" ||
		claims["vch"] != hash(payload) || claims["spk"] != hash(sdkPub) ||
		claims["cid"] != "site-client" || claims["org"] != "https://site.example.test" || len(claims) != 9 {
		t.Fatalf("claims %v", claims)
	}
	// No page named (an older frame): the client only.
	older, err := iss.IssueEncAuthBind("sid-1", payload, sdkPub, "site-client", "")
	if err != nil {
		t.Fatal(err)
	}
	oc := jwt.MapClaims{}
	if _, err := jwt.ParseWithClaims(older, oc, func(*jwt.Token) (any, error) { return &iss.voucherKey.PublicKey, nil }); err != nil {
		t.Fatal(err)
	}
	if _, has := oc["org"]; has || oc["cid"] != "site-client" {
		t.Fatalf("older frame: %v", oc)
	}
	if _, err := iss.IssueEncAuthBind("sid-1", payload, sdkPub, "", ""); err == nil {
		t.Fatal("a statement without its client")
	}
	if life := claims["exp"].(float64) - claims["iat"].(float64); life <= 0 || life > 300 {
		t.Fatalf("lives %v s", life)
	}
	for name, verify := range map[string]func(string) (map[string]any, error){
		"access token": iss.VerifyAccessToken, "platform token": iss.VerifyPlatformAccessToken,
	} {
		if _, err := verify(stmt); err == nil {
			t.Fatalf("the statement was accepted as a %s", name)
		}
	}
	// Nor is anything else the voucher key could sign, were it ever to.
	forged, err := signTypWith(iss.voucherKey, map[string]any{
		"iss": "https://id.example.test", "sub": "acct", "aud": "privasys-platform", "typ": "at+jwt",
		"iat": time.Now().Unix(), "exp": time.Now().Add(time.Minute).Unix(),
	}, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := iss.VerifyPlatformAccessToken(forged); err == nil {
		t.Fatal("a token signed with the voucher key was accepted")
	}
}

// Verifiers everywhere choose the key by its kid, and the set has two keys:
// nothing is signed without one. The voucher key signs through one function.
func TestEverySignatureNamesItsKey(t *testing.T) {
	signs := regexp.MustCompile(`\.SignedString\(`)
	files, _ := filepath.Glob("*.go")
	n := 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, loc := range signs.FindAllIndex(src, -1) {
			n++
			body := string(src[:loc[0]])
			body = body[strings.LastIndex(body, "\nfunc "):]
			if !strings.Contains(body, `token.Header["kid"] = `) {
				t.Errorf("%s signs a JWT without a kid", f)
			}
		}
	}
	if n != 2 {
		t.Errorf("%d places sign a JWT, want sign and signTypWith only", n)
	}
	err := filepath.WalkDir("..", func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		src, err := os.ReadFile(path)
		if strings.Contains(string(src), "voucherKey") && filepath.Base(path) != "voucher_key.go" && filepath.Base(path) != "issuer.go" {
			t.Errorf("%s uses the voucher key", path)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}
