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
	"github.com/Privasys/idp/internal/grantrecord"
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

	recPath := filepath.Join(t.TempDir(), "grant-record.jsonl")
	grants, err := grantrecord.Open(recPath, 1<<20, 2)
	if err != nil {
		t.Fatal(err)
	}
	oidc.SetGrantRecord(grants)
	defer oidc.SetGrantRecord(nil)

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

	// The same three are in the record beside the database.
	grants.Close()
	raw, err := os.ReadFile(recPath)
	if err != nil {
		t.Fatal(err)
	}
	var got []grantrecord.Entry
	for _, l := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		var e grantrecord.Entry
		if err := json.Unmarshal([]byte(l), &e); err != nil {
			t.Fatal(err, l)
		}
		got = append(got, e)
	}
	if len(got) != 3 {
		t.Fatalf("%d entries: %s", len(got), raw)
	}
	issued := got[0]
	if issued.Outcome != "issued" || issued.Account != id || issued.KeyID != kid || issued.Audience != "privasys-platform" ||
		len(issued.Roles) != 1 || issued.Roles[0] != "privasys-platform:manager" || issued.Seconds != 900 || issued.Address != "198.51.100.7" {
		t.Errorf("issued: %+v", issued)
	}
	if got[1].Outcome != "refused_audience" || got[1].Audience != "other" || got[2].Outcome != "unknown_account" || got[2].Account != "nobody" {
		t.Errorf("refused: %+v %+v", got[1], got[2])
	}
	if strings.Contains(string(raw), "access_token") || strings.Contains(string(raw), "eyJ") {
		t.Error("a token is in the record")
	}
}
