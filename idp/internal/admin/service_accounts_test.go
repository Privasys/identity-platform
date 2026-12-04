// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package admin

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/Privasys/idp/internal/clients"
	"github.com/Privasys/idp/internal/oidc"
	"github.com/Privasys/idp/internal/store"
	"github.com/Privasys/idp/internal/tokens"
)

func publicPEM(t *testing.T, pub crypto.PublicKey) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

func TestServiceAccounts(t *testing.T) {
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
	mux.HandleFunc("POST /admin/service-accounts/{id}/key", HandleSetServiceAccountKey(db, testAdminToken))
	mux.HandleFunc("POST /admin/service-accounts/{id}/audiences", HandleSetServiceAccountAudiences(db, testAdminToken))
	mux.HandleFunc("DELETE /admin/service-accounts/{id}", HandleDeleteServiceAccount(db, testAdminToken))
	mux.HandleFunc("POST /token", oidc.HandleToken(clients.NewRegistry(db), oidc.NewCodeStore(), nil, nil, iss, db, nil, nil))

	call := func(method, path string, in map[string]any) (int, map[string]any) {
		t.Helper()
		body := ""
		if in != nil {
			b, _ := json.Marshal(in)
			body = string(b)
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, operatorsRequest(method, path, strings.NewReader(body)))
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}
	// token asks for one, and returns the status and the error or the roles.
	token := func(key crypto.Signer, kid, id, audience string, change func(jwt.MapClaims)) (int, any) {
		t.Helper()
		method := jwt.SigningMethod(jwt.SigningMethodRS256)
		if _, ok := key.(*ecdsa.PrivateKey); ok {
			method = jwt.SigningMethodES256
		}
		claims := jwt.MapClaims{"iss": id, "sub": id, "aud": issuer, "exp": time.Now().Add(time.Minute).Unix()}
		if change != nil {
			change(claims)
		}
		tok := jwt.NewWithClaims(method, claims)
		if kid != "" {
			tok.Header["kid"] = kid
		}
		signed, err := tok.SignedString(key)
		if err != nil {
			t.Fatal(err)
		}
		scope := "openid"
		if audience != "" {
			scope += " audience:" + audience
		}
		r := httptest.NewRequest("POST", "/token", strings.NewReader(url.Values{
			"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"}, "assertion": {signed}, "scope": {scope},
		}.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, r)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		if rec.Code != http.StatusOK {
			return rec.Code, out["error"]
		}
		got, _, _ := jwt.NewParser().ParseUnverified(out["access_token"].(string), jwt.MapClaims{})
		return rec.Code, got.Claims.(jwt.MapClaims)["roles"]
	}

	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	ecKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	weak, _ := rsa.GenerateKey(rand.Reader, 1024)
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	edPub, _, _ := ed25519.GenerateKey(rand.Reader)
	private := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rsaKey)}))

	for name, in := range map[string]map[string]any{
		"no name":          {"public_key": publicPEM(t, &rsaKey.PublicKey), "audiences": []string{"p"}},
		"no audience":      {"display_name": "x", "public_key": publicPEM(t, &rsaKey.PublicKey)},
		"a bad audience":   {"display_name": "x", "public_key": publicPEM(t, &rsaKey.PublicKey), "audiences": []string{"a b"}},
		"no key":           {"display_name": "x", "audiences": []string{"p"}},
		"a private key":    {"display_name": "x", "public_key": private, "audiences": []string{"p"}},
		"a short RSA key":  {"display_name": "x", "public_key": publicPEM(t, &weak.PublicKey), "audiences": []string{"p"}},
		"P-384":            {"display_name": "x", "public_key": publicPEM(t, &p384.PublicKey), "audiences": []string{"p"}},
		"Ed25519":          {"display_name": "x", "public_key": publicPEM(t, edPub), "audiences": []string{"p"}},
		"an unknown field": {"display_name": "x", "public_key": publicPEM(t, &rsaKey.PublicKey), "audiences": []string{"p"}, "role": "r"},
	} {
		if code, out := call("POST", "/admin/service-accounts", in); code != http.StatusBadRequest {
			t.Errorf("%s: %d %v", name, code, out)
		}
	}
	code, made := call("POST", "/admin/service-accounts", map[string]any{
		"display_name": "one", "public_key": publicPEM(t, &rsaKey.PublicKey), "audiences": []string{"privasys-platform", "attestation-server"},
	})
	if code != http.StatusCreated || made["key"] != nil {
		t.Fatal(code, made)
	}
	id, kid := made["account_id"].(string), made["key_id"].(string)
	path := "/admin/service-accounts/" + id
	if code, _ := call("POST", "/admin/service-accounts", map[string]any{
		"display_name": "two", "public_key": publicPEM(t, &rsaKey.PublicKey), "audiences": []string{"p"},
	}); code != http.StatusConflict {
		t.Errorf("the key of another account: %d", code)
	}
	for _, role := range []string{"privasys-platform:manager", "other:manager"} {
		if err := db.GrantRole(id, role, "test"); err != nil {
			t.Fatal(err)
		}
	}

	manager := any([]any{"privasys-platform:manager"})
	for name, c := range map[string]struct {
		kid, id, audience string
		change            func(jwt.MapClaims)
		code              int
		want              any
	}{
		"its platform":        {kid, id, "privasys-platform", nil, 200, manager},
		"no audience named":   {kid, id, "", nil, 200, manager},
		"its second audience": {kid, id, "attestation-server", nil, 200, nil},
		"another audience":    {kid, id, "other", nil, 400, "invalid_target"},
		"another key id":      {"0123456789abcdef", id, "privasys-platform", nil, 400, "invalid_grant"},
		"no key id":           {"", id, "privasys-platform", nil, 400, "invalid_grant"},
		"another account":     {kid, "nobody", "privasys-platform", nil, 400, "invalid_grant"},
		"for another server":  {kid, id, "", func(c jwt.MapClaims) { c["aud"] = "https://other.test" }, 400, "invalid_grant"},
		"expired":             {kid, id, "", func(c jwt.MapClaims) { c["exp"] = time.Now().Add(-time.Minute).Unix() }, 400, "invalid_grant"},
		"without an expiry":   {kid, id, "", func(c jwt.MapClaims) { delete(c, "exp") }, 400, "invalid_grant"},
		"an hour long":        {kid, id, "", func(c jwt.MapClaims) { c["exp"] = time.Now().Add(time.Hour).Unix() }, 200, manager},
		"days long":           {kid, id, "", func(c jwt.MapClaims) { c["exp"] = time.Now().Add(3 * time.Hour).Unix() }, 400, "invalid_grant"},
	} {
		if code, got := token(rsaKey, c.kid, c.id, c.audience, c.change); code != c.code || !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: %d %v, want %d %v", name, code, got, c.code, c.want)
		}
	}
	if code, _ := token(ecKey, kid, id, "", nil); code != 400 {
		t.Error("another key with the right key id was accepted")
	}

	// A new key: both are accepted, the old one until the stored time.
	code, changed := call("POST", path+"/key", map[string]any{"public_key": publicPEM(t, &ecKey.PublicKey)})
	if until, _ := changed["old_key_until"].(float64); code != http.StatusOK || time.Until(time.Unix(int64(until), 0)) > time.Hour || until == 0 {
		t.Fatal(code, changed)
	}
	newKid := changed["key_id"].(string)
	for name, c := range map[string]struct {
		key crypto.Signer
		kid string
		ok  bool
	}{"new": {ecKey, newKid, true}, "old": {rsaKey, kid, true}, "old key, new id": {rsaKey, newKid, false}, "new key, old id": {ecKey, kid, false}} {
		if code, got := token(c.key, c.kid, id, "", nil); (code == 200) != c.ok {
			t.Errorf("within the hour, %s: %d %v", name, code, got)
		}
	}
	a, err := db.ServiceAccountByID(id)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := a.KeyFor(kid, a.PrevUntil.Add(-time.Second)); !ok {
		t.Error("the old key is refused before its time")
	}
	if _, ok := a.KeyFor(kid, a.PrevUntil); ok {
		t.Error("the old key is accepted at its end")
	}
	for name, k := range map[string]crypto.PublicKey{"the same key": &ecKey.PublicKey, "the one before": &rsaKey.PublicKey} {
		if code, _ := call("POST", path+"/key", map[string]any{"public_key": publicPEM(t, k)}); code != http.StatusConflict {
			t.Errorf("%s again: %d", name, code)
		}
	}
	// The key it has, with end_old_now: only the one before ends.
	code, changed = call("POST", path+"/key", map[string]any{"public_key": publicPEM(t, &ecKey.PublicKey), "end_old_now": true})
	if code != http.StatusOK || changed["key_id"] != newKid {
		t.Fatal(code, changed)
	}
	if code, _ := token(rsaKey, kid, id, "", nil); code != 400 {
		t.Error("the old key is accepted after it was ended")
	}
	if code, _ := token(ecKey, newKid, id, "", nil); code != 200 {
		t.Error("the present key ended with the old one")
	}

	// At once, for an emergency. The one before that is gone too.
	third, _ := rsa.GenerateKey(rand.Reader, 2048)
	code, changed = call("POST", path+"/key", map[string]any{"public_key": publicPEM(t, &third.PublicKey), "end_old_now": true})
	if code != http.StatusOK || changed["old_key_until"] != 0.0 {
		t.Fatal(code, changed)
	}
	for name, c := range map[string]struct {
		key crypto.Signer
		kid string
		ok  bool
	}{"third": {third, changed["key_id"].(string), true}, "second": {ecKey, newKid, false}, "first": {rsaKey, kid, false}} {
		if code, _ := token(c.key, c.kid, id, "", nil); (code == 200) != c.ok {
			t.Errorf("after an emergency, %s: %d", name, code)
		}
	}

	// Its audiences can be narrowed.
	if code, _ := call("POST", path+"/audiences", map[string]any{"audiences": []string{"attestation-server"}}); code != http.StatusOK {
		t.Fatal(code)
	}
	if code, got := token(third, changed["key_id"].(string), id, "privasys-platform", nil); code != 400 || got != "invalid_target" {
		t.Errorf("an audience taken away: %d %v", code, got)
	}

	_, list := call("GET", "/admin/service-accounts", nil)
	if l := list["service_accounts"].([]any); len(l) != 1 || l[0].(map[string]any)["key_id"] != changed["key_id"] || l[0].(map[string]any)["previous_key_id"] != nil {
		t.Errorf("list %v", list)
	}

	// Deleting one with a manager role has to be said.
	if code, _ := call("DELETE", path, nil); code != http.StatusConflict {
		t.Errorf("deleting a manager without saying so: %d", code)
	}
	if roles, _ := db.GetRoles(id); len(roles) != 2 {
		t.Errorf("a refused deletion left %v", roles)
	}
	if code, out := call("DELETE", path, map[string]any{"with_manager_role": true}); code != http.StatusOK {
		t.Fatal(code, out)
	}
	if roles, _ := db.GetRoles(id); len(roles) != 0 {
		t.Errorf("roles left: %v", roles)
	}
	if code, _ := token(third, changed["key_id"].(string), id, "attestation-server", nil); code != 400 {
		t.Errorf("a deleted account got a token: %d", code)
	}
	for _, p := range []string{path + "/key", path + "/audiences"} {
		in := map[string]any{"audiences": []string{"p"}}
		if strings.HasSuffix(p, "/key") {
			in = map[string]any{"public_key": publicPEM(t, &rsaKey.PublicKey)}
		}
		if code, _ := call("POST", p, in); code != http.StatusNotFound {
			t.Errorf("%s of an unknown account: %d", p, code)
		}
	}

	// A person's account is no service account.
	if err := db.EnsureUser("person"); err != nil {
		t.Fatal(err)
	}
	if code, _ := call("DELETE", "/admin/service-accounts/person", map[string]any{"with_manager_role": true}); code != http.StatusNotFound || !db.UserExists("person") {
		t.Errorf("a person was deleted as a service account: %d", code)
	}
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest("GET", "/admin/service-accounts", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("without the admin token: %d", rec.Code)
	}
}
