// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package admin

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/Privasys/idp/internal/clients"
	"github.com/Privasys/idp/internal/oidc"
	"github.com/Privasys/idp/internal/store"
	"github.com/Privasys/idp/internal/tokens"
)

// An attestation-server token lasts 15 minutes unless an operator marked the
// account long-lived, and the mark never lengthens a token for another
// audience.
func TestAttestationServerTokensAreShortUnlessTheAccountIsMarked(t *testing.T) {
	const issuer = "https://id.example.test"
	db, err := store.Open(filepath.Join(t.TempDir(), "idp.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	iss, err := tokens.NewIssuer(filepath.Join(t.TempDir(), "key.pem"), issuer)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /admin/service-accounts", HandleListServiceAccounts(db, testAdminToken))
	mux.HandleFunc("POST /admin/service-accounts", HandleCreateServiceAccount(db, testAdminToken))
	mux.HandleFunc("POST /admin/service-accounts/{id}/long-lived", HandleSetServiceAccountLongLived(db, testAdminToken))
	mux.HandleFunc("POST /token", oidc.HandleToken(clients.NewRegistry(db), oidc.NewCodeStore(), nil, nil, iss, db, nil, nil))

	call := func(method, path, body string) (int, map[string]any) {
		t.Helper()
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, operatorsRequest(method, path, strings.NewReader(body)))
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	b, _ := json.Marshal(map[string]any{"display_name": "hands tokens on", "public_key": publicPEM(t, &key.PublicKey),
		"audiences": []string{"attestation-server", "privasys-platform"}})
	code, made := call("POST", "/admin/service-accounts", string(b))
	if code != http.StatusCreated {
		t.Fatal(code, made)
	}
	id, kid := made["account_id"].(string), made["key_id"].(string)

	// lifetime asks for a token and returns its lifetime and expires_in.
	lifetime := func(audience string) (time.Duration, float64) {
		t.Helper()
		tok := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{"iss": id, "sub": id, "aud": issuer, "exp": time.Now().Add(time.Minute).Unix()})
		tok.Header["kid"] = kid
		signed, err := tok.SignedString(key)
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest("POST", "/token", strings.NewReader(url.Values{
			"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"}, "assertion": {signed}, "scope": {"openid audience:" + audience},
		}.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, r)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		if rec.Code != http.StatusOK {
			t.Fatal(audience, rec.Code, out)
		}
		got, _, err := jwt.NewParser().ParseUnverified(out["access_token"].(string), jwt.MapClaims{})
		if err != nil {
			t.Fatal(err)
		}
		c := got.Claims.(jwt.MapClaims)
		return time.Duration(int64(c["exp"].(float64))-int64(c["iat"].(float64))) * time.Second, out["expires_in"].(float64)
	}
	marked := func() any {
		_, list := call("GET", "/admin/service-accounts", "")
		return list["service_accounts"].([]any)[0].(map[string]any)["long_lived"]
	}

	if m := marked(); m != false {
		t.Fatalf("a new account is long-lived: %v", m)
	}
	for _, aud := range []string{"attestation-server", "privasys-platform"} {
		if d, in := lifetime(aud); d != 15*time.Minute || in != 900 {
			t.Errorf("unmarked, %s: %v, expires_in %v", aud, d, in)
		}
	}

	for _, body := range []string{``, `{}`, `{"long_lived": "yes"}`, `{"long_lived": true, "audiences": ["x"]}`} {
		if code, _ := call("POST", "/admin/service-accounts/"+id+"/long-lived", body); code != http.StatusBadRequest {
			t.Errorf("%q: %d", body, code)
		}
	}
	if code, _ := call("POST", "/admin/service-accounts/nobody/long-lived", `{"long_lived": true}`); code != http.StatusNotFound {
		t.Errorf("an unknown account: %d", code)
	}
	if code, out := call("POST", "/admin/service-accounts/"+id+"/long-lived", `{"long_lived": true}`); code != http.StatusOK || out["long_lived"] != true {
		t.Fatal(code, out)
	}
	if m := marked(); m != true {
		t.Fatalf("marked, listed as %v", m)
	}
	if d, _ := lifetime("attestation-server"); d < 365*24*time.Hour {
		t.Errorf("marked, attestation-server: %v", d)
	}
	if d, _ := lifetime("privasys-platform"); d != 15*time.Minute {
		t.Errorf("marked, privasys-platform: %v", d)
	}

	if code, _ := call("POST", "/admin/service-accounts/"+id+"/long-lived", `{"long_lived": false}`); code != http.StatusOK {
		t.Fatal(code)
	}
	if d, _ := lifetime("attestation-server"); d != 15*time.Minute {
		t.Errorf("unmarked again, attestation-server: %v", d)
	}
}
