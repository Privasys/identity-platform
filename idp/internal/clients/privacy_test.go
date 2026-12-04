// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package clients

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Privasys/idp/internal/store"
)

func TestPrivacyPolicy(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "idp.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	reg := NewRegistry(db)
	if _, err := reg.RegisterWithID("site", "Site", []string{"https://site.example/"}, "", []string{"email"}); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /clients/{id}/privacy-policy", HandleSetPrivacyPolicy(reg, "admin"))
	set := func(client, token, body string) int {
		r := httptest.NewRequest("POST", "/clients/"+client+"/privacy-policy", strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, r)
		return rec.Code
	}
	const good = "https://site.example/legal/privacy?lang=en#top"
	for _, c := range []struct {
		client, token, body string
		code                int
		want                string
	}{
		{"site", "admin", `{"url":"` + good + `"}`, http.StatusOK, good},
		{"site", "other", `{"url":""}`, http.StatusUnauthorized, good},
		{"site", "admin", `{}`, http.StatusBadRequest, good},
		{"nobody", "admin", `{"url":"` + good + `"}`, http.StatusBadRequest, good},
		{"site", "admin", `{"url":"http://site.example/privacy"}`, http.StatusBadRequest, good},
		{"site", "admin", `{"url":"javascript:alert(1)"}`, http.StatusBadRequest, good},
		{"site", "admin", `{"url":"https://:443/privacy"}`, http.StatusBadRequest, good},
		{"site", "admin", `{"url":"https://u:p@site.example/"}`, http.StatusBadRequest, good},
		{"site", "admin", `{"url":"https://sité.example/"}`, http.StatusBadRequest, good},
		{"site", "admin", `{"url":""}`, http.StatusOK, ""},
	} {
		if code := set(c.client, c.token, c.body); code != c.code {
			t.Errorf("%+v: %d", c, code)
		}
		if client, err := reg.Get("site"); err != nil || client.PrivacyPolicyURL != c.want {
			t.Errorf("after %+v: %q %v", c, client.PrivacyPolicyURL, err)
		}
	}
}
