// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package vault

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Privasys/idp/internal/store"
	"github.com/Privasys/idp/internal/tokens"
	"github.com/golang-jwt/jwt/v5"
)

// Each control plane needs the manager role of the platform its token is for,
// and the grant names that platform.
func TestAGrantNeedsTheManagerRoleOfTheTokensPlatform(t *testing.T) {
	tokens.SetPlatformAudiences([]string{"privasys-platform-test"})
	defer tokens.SetPlatformAudiences(nil)
	dir := t.TempDir()
	iss, err := tokens.NewIssuer(filepath.Join(dir, "key.pem"), "https://id.example.test")
	if err != nil {
		t.Fatal(err)
	}
	db, err := store.Open(filepath.Join(dir, "idp.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for sub, role := range map[string]string{"prod": "privasys-platform:manager", "test": "privasys-platform-test:manager"} {
		if _, err := db.Exec("INSERT INTO users (user_id) VALUES (?)", sub); err != nil {
			t.Fatal(err)
		}
		if err := db.GrantRole(sub, role, "admin"); err != nil {
			t.Fatal(err)
		}
	}
	h := HandleKeyCreationGrant(iss, db)
	ask := func(sub, aud, scope string) (int, jwt.MapClaims) {
		tok, err := iss.IssueAccessToken(sub, aud, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		body := `{"scope":"` + scope + `","owner":"owner-1","key_type":"Aes256GcmKey","policy":{},"cnf_x5t_s256":"x"}`
		r := httptest.NewRequest("POST", "/vault/key-creation-grant", strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+tok)
		w := httptest.NewRecorder()
		h(w, r)
		claims := jwt.MapClaims{}
		if w.Code == http.StatusOK {
			var out struct{ Grant string }
			_ = json.Unmarshal(w.Body.Bytes(), &out)
			_, _, _ = jwt.NewParser().ParseUnverified(out.Grant, claims)
		}
		return w.Code, claims
	}
	for _, scope := range []string{"apps.privasys.org/app-1", "vaults/vault-1"} {
		for _, c := range []struct {
			sub, aud string
			ok       bool
		}{
			{"prod", "privasys-platform", true},
			{"test", "privasys-platform-test", true},
			{"test", "privasys-platform", false},      // test's role does not open production
			{"prod", "privasys-platform-test", false}, // nor the other way round
			{"nobody", "privasys-platform", false},
		} {
			code, claims := ask(c.sub, c.aud, scope)
			if c.ok != (code == http.StatusOK) {
				t.Errorf("%s with %s for %s: %d", c.sub, c.aud, scope, code)
			}
			if c.ok && claims["platform"] != c.aud {
				t.Errorf("%s with %s for %s: the grant names platform %v", c.sub, c.aud, scope, claims["platform"])
			}
		}
	}
	// A person's own grant needs no manager role, and names the platform too.
	for _, aud := range []string{"privasys-platform", "privasys-platform-test"} {
		if code, claims := ask("nobody", aud, "users/nobody"); code != http.StatusOK || claims["platform"] != aud {
			t.Errorf("a user-scoped grant with %s: %d, platform %v", aud, code, claims["platform"])
		}
	}
	// A token that is not for a platform gets no grant.
	if code, _ := ask("prod", "attestation-server", "apps.privasys.org/app-1"); code == http.StatusOK {
		t.Error("a token for another audience got a grant")
	}
}
