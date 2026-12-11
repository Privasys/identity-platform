// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package admin

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Privasys/idp/internal/adminauth"
	"github.com/Privasys/idp/internal/store"
	"github.com/Privasys/idp/internal/tokens"
)

const exportApp = "0123456789abcdef0123456789abcdef"

func exportRig(t *testing.T) (*store.DB, http.Handler) {
	t.Helper()
	dir := t.TempDir()
	db, err := store.Open(filepath.Join(dir, "idp.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	for _, u := range []string{"acct-1", "acct-2"} {
		if err := db.EnsureUser(u); err != nil {
			t.Fatal(err)
		}
	}
	issuer, err := tokens.NewIssuer(filepath.Join(dir, "signing.pem"), "https://privasys.id")
	if err != nil {
		t.Fatal(err)
	}
	rec, err := adminauth.OpenRecord(filepath.Join(dir, "admin-record.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { rec.Close() })
	mux := http.NewServeMux()
	mux.HandleFunc("POST /admin/roles", HandleGrantRole(db, testAdminToken))
	mux.HandleFunc("DELETE /admin/roles", HandleRevokeRole(db, testAdminToken))
	mux.HandleFunc("POST /admin/app-roles", HandleGrantAppRole(db, issuer, testAdminToken))
	return db, rec.Wrap(mux)
}

func send(h http.Handler, method, path, body string) int {
	w := httptest.NewRecorder()
	h.ServeHTTP(w, operatorsRequest(method, path, strings.NewReader(body)))
	return w.Code
}

func holds(db *store.DB, user, role string) bool {
	roles, _ := db.GetRoles(user)
	for _, r := range roles {
		if r == role {
			return true
		}
	}
	return false
}

// The admin token never grants an app's export role: only the key's owner or
// a holder does, with their own Wallet card.
func TestTheAdminTokenCannotGrantAnExportRole(t *testing.T) {
	db, h := exportRig(t)
	role := "privasys-platform:app:" + exportApp + ":exporter"
	for _, r := range []string{role, strings.ToUpper(role), " " + role + " ", role + ":x"} {
		if code := send(h, "POST", "/admin/roles", `{"user_id":"acct-1","role":"`+r+`"}`); code != http.StatusForbidden {
			t.Errorf("%q: %d", r, code)
		}
	}
	if roles, _ := db.GetRoles("acct-1"); len(roles) != 0 {
		t.Fatalf("granted: %v", roles)
	}
	// Other roles still work.
	if code := send(h, "POST", "/admin/roles", `{"user_id":"acct-1","role":"privasys-platform:manager"}`); code != http.StatusOK {
		t.Fatalf("an ordinary role: %d", code)
	}
	// Nor does the app-role route the control plane uses.
	if code := send(h, "POST", "/admin/app-roles", `{"user_id":"acct-1","role":"`+role+`"}`); code != http.StatusBadRequest || holds(db, "acct-1", role) {
		t.Fatalf("app-roles: %d", code)
	}
}

// An operator may still take one away, and the app's chain records it.
func TestAnOperatorRemovalOfAnExportRoleIsReported(t *testing.T) {
	db, h := exportRig(t)
	role := "privasys-platform:app:" + exportApp + ":exporter"
	if err := db.GrantRole("acct-1", role, "test"); err != nil {
		t.Fatal(err)
	}
	var got []string
	OnExportRoleRemoved = func(user, r string) { got = append(got, user+" "+r) }
	t.Cleanup(func() { OnExportRoleRemoved = nil })
	if code := send(h, "DELETE", "/admin/roles", `{"user_id":"acct-1","role":"`+role+`"}`); code != http.StatusOK || holds(db, "acct-1", role) {
		t.Fatalf("delete: %d", code)
	}
	// An absent role reports nothing; another role reports nothing.
	_ = send(h, "DELETE", "/admin/roles", `{"user_id":"acct-1","role":"`+role+`"}`)
	_ = db.GrantRole("acct-1", "privasys-platform:manager", "test")
	_ = send(h, "DELETE", "/admin/roles", `{"user_id":"acct-1","role":"privasys-platform:manager"}`)
	if len(got) != 1 || got[0] != "acct-1 "+role {
		t.Fatalf("reported: %v", got)
	}
}

// One key owner per app: syncing a new one moves it.
func TestTheKeyOwnerHasOneHolderPerApp(t *testing.T) {
	db, h := exportRig(t)
	role := "privasys-platform:app:" + exportApp + ":key-owner"
	other := "privasys-platform:app:fedcba9876543210fedcba9876543210:key-owner"
	_ = db.GrantRole("acct-2", other, "test")
	if code := send(h, "POST", "/admin/app-roles", `{"user_id":"acct-1","role":"`+role+`"}`); code != http.StatusOK || !holds(db, "acct-1", role) {
		t.Fatalf("first: %d", code)
	}
	if code := send(h, "POST", "/admin/app-roles", `{"user_id":"acct-2","role":"`+role+`"}`); code != http.StatusOK {
		t.Fatalf("move: %d", code)
	}
	if holds(db, "acct-1", role) || !holds(db, "acct-2", role) || !holds(db, "acct-2", other) {
		t.Fatal("the key owner did not move, or another app's moved too")
	}
}
