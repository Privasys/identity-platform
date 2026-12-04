// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package sessions

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Privasys/idp/internal/tokens"
	"github.com/Privasys/idp/internal/walletsession"
)

// The session a sign-in opens approves apps for that sign-in's client only.
func TestASignInApprovesForItsOwnClient(t *testing.T) {
	s := newTestStore(t)
	iss, err := tokens.NewIssuer(filepath.Join(t.TempDir(), "key.pem"), "https://id.example.test")
	if err != nil {
		t.Fatal(err)
	}
	s.SetWalletSessionResolver(func(string) (string, bool) { return "user-1", true })
	s.SetClientNameResolver(func(id string) string { return map[string]string{"site": "The Site"}[id] })
	mux := http.NewServeMux()
	mux.HandleFunc("POST /sessions/encauth", s.HandlePostEncAuth(iss))
	mux.HandleFunc("PUT /sessions/{sid}/encauth", s.HandlePutEncAuth(iss))
	mux.HandleFunc("GET /sessions/me", s.HandleListMine(iss))
	srv := walletsession.Guard(mux, func(token string) (string, bool) {
		return strings.TrimPrefix(token, "signin-"), strings.HasPrefix(token, "signin-")
	})
	do := func(method, path, token, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer wallet:"+token)
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, r)
		return rec
	}
	for _, c := range []struct {
		token string
		want  int
	}{
		{"signin-site", http.StatusOK}, {"signin-other", http.StatusForbidden},
		{"signin-", http.StatusOK}, // its client is not known here
		{"own", http.StatusOK},
	} {
		if rec := do("POST", "/sessions/encauth", c.token, `{"client_id":"site"}`); rec.Code != c.want {
			t.Errorf("POST with %q: %d %s, want %d", c.token, rec.Code, rec.Body, c.want)
		}
	}

	sess, err := s.FindOrCreateForApp("user-1", "site", "", defaultEncAuthTTL)
	if err != nil {
		t.Fatal(err)
	}
	payload, sig := signedVoucher(t, "user-1", sess.SID, bytes32(0xa0))
	b64 := base64.RawURLEncoding.EncodeToString
	voucher := `{"payload":"` + b64(payload) + `","hw_sig":"` + b64(sig) + `","host":"app.example"}`
	for token, want := range map[string]int{"signin-other": http.StatusForbidden, "signin-site": http.StatusOK, "own": http.StatusOK} {
		if rec := do("PUT", "/sessions/"+sess.SID+"/encauth", token, voucher); rec.Code != want {
			t.Errorf("PUT with %q: %d %s, want %d", token, rec.Code, rec.Body, want)
		}
	}

	if c := s.ActiveClient(sess.SID); c != "site" {
		t.Errorf("the client of a live session: %q", c)
	}
	ended, err := s.Create("", "user-1", "site", "", defaultEncAuthTTL)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Revoke(ended.SID); err != nil {
		t.Fatal(err)
	}
	if c := s.ActiveClient(ended.SID) + s.ActiveClient("unknown") + s.ActiveClient(""); c != "" {
		t.Errorf("a session that is not live has the client %q", c)
	}

	var list struct {
		Sessions []struct {
			ClientID   string `json:"client_id"`
			ClientName string `json:"client_name"`
		}
	}
	if err := json.Unmarshal(do("GET", "/sessions/me", "own", "").Body.Bytes(), &list); err != nil || len(list.Sessions) == 0 {
		t.Fatal(err, list)
	}
	for _, l := range list.Sessions {
		if l.ClientID != "site" || l.ClientName != "The Site" {
			t.Errorf("listed as %+v", l)
		}
	}
}
