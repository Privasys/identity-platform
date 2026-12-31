// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package admin

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Privasys/idp/internal/store"
)

func TestGrantAppRoleNeedsAnAccount(t *testing.T) {
	const app = "privasys-platform:app:f555f319bfa94fc0bcae2c8c714fb31a:"
	db, err := store.Open(filepath.Join(t.TempDir(), "idp.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	for _, u := range []string{"alice", "bob"} {
		if _, err := db.Exec("INSERT INTO users (user_id) VALUES (?)", u); err != nil {
			t.Fatal(err)
		}
	}
	grant := func(user, tier string) (int, map[string]string) {
		t.Helper()
		req := httptest.NewRequest("POST", "/admin/app-roles", strings.NewReader(`{"user_id":"`+user+`","role":"`+app+tier+`"}`))
		req.Header.Set("Authorization", "Bearer admin-token")
		rec := httptest.NewRecorder()
		HandleGrantAppRole(db, nil, "admin-token")(rec, req)
		var body map[string]string
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("%d %s", rec.Code, rec.Body)
		}
		return rec.Code, body
	}
	holds := func(user, tier string, want bool) {
		t.Helper()
		got, err := db.HasRole(user, app+tier)
		if err != nil || got != want {
			t.Errorf("%s holds %s: %v (%v), want %v", user, tier, got, err, want)
		}
	}

	for _, tier := range []string{"owner", "key-owner"} {
		// Twice: the control plane sends its roles again.
		for range 2 {
			if code, body := grant("alice", tier); code != http.StatusOK || body["status"] != "granted" {
				t.Fatalf("grant %s: %d %v", tier, code, body)
			}
		}
		if code, body := grant("nobody", tier); code != http.StatusNotFound || body["code"] != "user_unknown" {
			t.Errorf("%s to no account: %d %v", tier, code, body)
		}
		holds("alice", tier, true) // a refused grant takes nothing away
		if code, _ := grant("bob", tier); code != http.StatusOK {
			t.Errorf("grant %s to bob: %d", tier, code)
		}
		holds("bob", tier, true)
	}
	holds("alice", "owner", true)      // an app has several owners
	holds("alice", "key-owner", false) // and one key owner

	db.Close()
	if code, body := grant("alice", "owner"); code != http.StatusInternalServerError || body["code"] != "" {
		t.Errorf("with the store gone: %d %v, want 500 and no code", code, body)
	}
}
