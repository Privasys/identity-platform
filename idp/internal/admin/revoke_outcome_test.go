// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package admin

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Privasys/idp/internal/adminauth"
	"github.com/Privasys/idp/internal/store"
)

// Removing a role says whether it was held, in the answer and in the record.
func TestARevokeSaysWhetherTheRoleWasHeld(t *testing.T) {
	dir := t.TempDir()
	db, err := store.Open(filepath.Join(dir, "idp.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec("INSERT INTO users (user_id) VALUES ('acct-1')"); err != nil {
		t.Fatal(err)
	}
	if err := db.GrantRole("acct-1", "privasys-platform:account:a:member", "test"); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "admin-record.jsonl")
	rec, err := adminauth.OpenRecord(path)
	if err != nil {
		t.Fatal(err)
	}
	defer rec.Close()
	mux := http.NewServeMux()
	mux.HandleFunc("DELETE /admin/roles", HandleRevokeRole(db, testAdminToken))
	h := rec.Wrap(mux)

	for _, want := range []string{"revoked", "absent"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, operatorsRequest("DELETE", "/admin/roles",
			strings.NewReader(`{"user_id":"acct-1","role":"privasys-platform:account:a:member"}`)))
		var out map[string]string
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		if w.Code != http.StatusOK || out["status"] != "ok" || out["outcome"] != want {
			t.Fatalf("want %s: %d %v", want, w.Code, out)
		}
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) != 2 {
		t.Fatalf("%d lines in the record", len(lines))
	}
	for i, want := range []string{"revoked", "absent"} {
		var e adminauth.Entry
		if err := json.Unmarshal([]byte(lines[i]), &e); err != nil || e.Outcome != want {
			t.Fatalf("line %d: outcome %q (%v), want %s", i+1, e.Outcome, err, want)
		}
	}
}
