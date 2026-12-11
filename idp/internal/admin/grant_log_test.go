// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package admin

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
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

// Every token a service account gets, and every one it is refused, is logged
// with the account, the key, the audience, the roles, the lifetime and the
// address our proxy saw.
func TestServiceAccountGrantsAreLogged(t *testing.T) {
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
	mux.HandleFunc("POST /admin/service-accounts", HandleCreateServiceAccount(db, testAdminToken))
	mux.HandleFunc("POST /token", oidc.HandleToken(clients.NewRegistry(db), oidc.NewCodeStore(), nil, nil, iss, db, nil, nil))
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	b, _ := json.Marshal(map[string]any{"display_name": "x", "public_key": publicPEM(t, &key.PublicKey), "audiences": []string{"privasys-platform"}})
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, operatorsRequest("POST", "/admin/service-accounts", strings.NewReader(string(b))))
	var made map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &made)
	id, kid := made["account_id"].(string), made["key_id"].(string)
	if err := db.GrantRole(id, "privasys-platform:manager", "test"); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	log.SetOutput(&out)
	defer log.SetOutput(os.Stderr)
	ask := func(sub, audience string) int {
		tok := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{"iss": sub, "sub": sub, "aud": issuer, "exp": time.Now().Add(time.Minute).Unix()})
		tok.Header["kid"] = kid
		signed, _ := tok.SignedString(key)
		r := httptest.NewRequest("POST", "/token", strings.NewReader(url.Values{
			"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"}, "assertion": {signed}, "scope": {"openid audience:" + audience},
		}.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("X-Forwarded-For", "203.0.113.9, 198.51.100.7")
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, r)
		return rec.Code
	}

	if code := ask(id, "privasys-platform"); code != http.StatusOK {
		t.Fatal(code)
	}
	want := "jwt-bearer: issued to " + id + " key " + kid + ` aud "privasys-platform" roles ["privasys-platform:manager"] for 900s from 198.51.100.7`
	if !strings.Contains(out.String(), want) {
		t.Errorf("issued:\n%s\nwant %s", out.String(), want)
	}
	out.Reset()
	if code := ask(id, "other"); code != http.StatusBadRequest || !strings.Contains(out.String(), `refused audience "other" for `+id+" from 198.51.100.7") {
		t.Errorf("another audience: %d %s", code, out.String())
	}
	out.Reset()
	if code := ask("nobody", "privasys-platform"); code != http.StatusBadRequest || !strings.Contains(out.String(), `unknown account "nobody" from 198.51.100.7`) {
		t.Errorf("an unknown account: %d %s", code, out.String())
	}
}
