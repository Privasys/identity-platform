// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package sessions

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Privasys/idp/internal/tokens"
)

// The wallet asks GET /sessions/me whether its platform key was ended, and
// makes a new one only on a 401.
func TestSessionsMeAnswers401ForAnEndedKey(t *testing.T) {
	tokens.SetPlatformAudiences([]string{"privasys-platform-test"})
	defer tokens.SetPlatformAudiences(nil)
	for _, aud := range tokens.PlatformAudiences() {
		s := newTestStore(t)
		iss, err := tokens.NewIssuer(filepath.Join(t.TempDir(), "key.pem"), "https://id.example.test")
		if err != nil {
			t.Fatal(err)
		}
		iss.SetAccountResolver(s.ActiveAccount)
		s.SetWalletSessionResolver(func(string) (string, bool) { return "user-1", true })
		call := func(h http.HandlerFunc, method, bearer, body string) *httptest.ResponseRecorder {
			r := httptest.NewRequest(method, "/", strings.NewReader(body))
			r.Header.Set("Authorization", "Bearer "+bearer)
			rec := httptest.NewRecorder()
			h(rec, r)
			return rec
		}
		var key struct{ SID, Token string }
		rec := call(s.HandleCreateAPIKey(iss, "unused"), "POST", "wallet:any", `{"label":"key","audience":"`+aud+`"}`)
		if err := json.Unmarshal(rec.Body.Bytes(), &key); err != nil || key.Token == "" {
			t.Fatalf("%s: create: %d %s", aud, rec.Code, rec.Body)
		}
		if rec := call(s.HandleListMine(iss), "GET", key.Token, ""); rec.Code != http.StatusOK {
			t.Fatalf("%s: a live key: %d %s", aud, rec.Code, rec.Body)
		}
		if err := s.Revoke(key.SID); err != nil {
			t.Fatal(err)
		}
		if rec := call(s.HandleListMine(iss), "GET", key.Token, ""); rec.Code != http.StatusUnauthorized {
			t.Errorf("%s: an ended key: %d, want 401", aud, rec.Code)
		}
	}
}
