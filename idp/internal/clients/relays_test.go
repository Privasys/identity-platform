// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package clients

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Privasys/idp/internal/store"
)

func TestRelays(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "idp.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	reg := NewRegistry(db)
	if _, err := reg.RegisterWithID("site", "Site", []string{"https://site.example/"}, "", []string{"email"}); err != nil {
		t.Fatal(err)
	}
	relays := func() []string {
		c, err := reg.Get("site")
		if err != nil {
			t.Fatal(err)
		}
		return c.RelayURLs()
	}
	if got := relays(); !slices.Equal(got, []string{DefaultRelay}) {
		t.Fatalf("none registered: %v", got)
	}
	own := []string{"wss://relay.site.example/relay", DefaultRelay, "wss://relay.site.example:8443/a/b-c"}
	if err := reg.SetRelays("site", append(own, own[0])); err != nil {
		t.Fatal(err)
	}
	if got := relays(); !slices.Equal(got, own) {
		t.Fatalf("registered: %v", got)
	}
	for _, bad := range []string{
		"", "relay.site.example", "ws://relay.site.example/relay", "https://relay.site.example/relay",
		"wss://relay.site.example", "wss://relay.site.example/", "wss://relay.site.example/relay/",
		"wss://u:p@relay.site.example/relay", "wss://relay.site.example/relay?x=1", "wss://relay.site.example/relay#x",
		"wss://relay.site.example/relay?", "wss://Relay.site.example/relay", "WSS://relay.site.example/relay",
		"wss://relay.site.example/re%6cay", "wss://relay.site.example/../relay", "wss://localhost/relay",
		"wss://rélay.site.example/relay", " wss://relay.site.example/relay",
	} {
		if err := reg.SetRelays("site", []string{bad}); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
	if got := relays(); !slices.Equal(got, own) {
		t.Fatalf("a refused list changed it: %v", got)
	}
	if err := reg.SetRelays("nobody", own); err == nil {
		t.Error("an unknown client was accepted")
	}

	mux := http.NewServeMux()
	mux.HandleFunc("POST /clients/{id}/relays", HandleSetRelays(reg, "admin"))
	set := func(token, body string) int {
		r := httptest.NewRequest("POST", "/clients/site/relays", strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, r)
		return rec.Code
	}
	if code := set("other", `{"relays":[]}`); code != http.StatusUnauthorized {
		t.Errorf("without the admin token: %d", code)
	}
	if code := set("admin", `{}`); code != http.StatusBadRequest || !slices.Equal(relays(), own) {
		t.Errorf("no list: %d, %v", code, relays())
	}
	if code := set("admin", `{"relays":[]}`); code != http.StatusOK || !slices.Equal(relays(), []string{DefaultRelay}) {
		t.Errorf("an empty list: %d, %v", code, relays())
	}
}
