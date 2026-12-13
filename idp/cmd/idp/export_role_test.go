// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/Privasys/idp/internal/exportrole"
	"github.com/Privasys/idp/internal/fido2"
	"github.com/Privasys/idp/internal/sessions"
	"github.com/Privasys/idp/internal/store"
	"github.com/Privasys/idp/internal/tokens"
)

// The export role's routes take a person's own platform sign-in, and nothing
// else: not a service account's token, a wallet session, a token for another
// audience, or a token whose session has ended.
func TestTheExportRoleRoutesTakeOnlyAPersonsLiveSignIn(t *testing.T) {
	dir := t.TempDir()
	db, err := store.Open(filepath.Join(dir, "idp.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	issuer, err := tokens.NewIssuer(filepath.Join(dir, "signing.pem"), "https://privasys.id")
	if err != nil {
		t.Fatal(err)
	}
	sess, err := sessions.New(db)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.EnsureUser("acct-1"); err != nil {
		t.Fatal(err)
	}
	live, err := sess.Create("sid-live", "acct-1", "privasys-platform", "", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sess.Create("sid-ended", "acct-1", "privasys-platform", "", time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := sess.Revoke("sid-ended"); err != nil {
		t.Fatal(err)
	}
	tok := func(sub, aud, sid string) string {
		s, err := issuer.IssueAccessTokenWithSID(sub, aud, sid, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	person := platformPerson(issuer, sess)
	try := func(auth string) (string, string, int) {
		r := httptest.NewRequest("GET", "/app-roles/x/exporters", nil)
		if auth != "" {
			r.Header.Set("Authorization", auth)
		}
		w := httptest.NewRecorder()
		user, aud, ok := person(w, r)
		if ok {
			return user, aud, http.StatusOK
		}
		return "", "", w.Code
	}
	if user, aud, code := try("Bearer " + tok("acct-1", "privasys-platform", live.SID)); code != http.StatusOK || user != "acct-1" || aud != "privasys-platform" {
		t.Fatalf("a person's sign-in: %d %s %s", code, user, aud)
	}
	for name, auth := range map[string]string{
		"no token":                 "",
		"a service account":        "Bearer " + tok("svc-1", "privasys-platform", ""),
		"an ended session":         "Bearer " + tok("acct-1", "privasys-platform", "sid-ended"),
		"an unknown session":       "Bearer " + tok("acct-1", "privasys-platform", "sid-none"),
		"another audience":         "Bearer " + tok("acct-1", "privasys-vault-keycreate", live.SID),
		"a wallet session":         "Bearer wallet:abc",
		"another person's session": "Bearer " + tok("acct-2", "privasys-platform", live.SID),
		"not a token":              "Bearer abc",
	} {
		if _, _, code := try(auth); code != http.StatusUnauthorized {
			t.Errorf("%s: %d", name, code)
		}
	}
}

// Every route registers on one mux with the rest of the server's patterns
// near them: overlapping patterns panic at start (idp-v0.3.148 did).
func TestTheExportRoleRoutesRegisterWithTheRest(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /wallet/app-messages", func(http.ResponseWriter, *http.Request) {})
	mux.HandleFunc("POST /wallet/approvals/{id}/begin", func(http.ResponseWriter, *http.Request) {})
	mux.HandleFunc("POST /wallet/approvals/{id}/answer", func(http.ResponseWriter, *http.Request) {})
	registerExportRoleRoutes(mux, &exportrole.Handlers{}, &fido2.RoleGrants{})
	for _, p := range []string{
		"GET /app-roles/0123/exporters", "POST /app-roles/0123/exporters", "DELETE /app-roles/0123/exporters/u",
		"GET /app-roles/0123/grants/g", "GET /app-roles/grants/exporters", "POST /app-roles/0123/fingerprints",
		"GET /wallet/role-grants/pending", "POST /wallet/role-grants/g/begin", "POST /wallet/role-grants/g/answer",
	} {
		var method, path string
		fmt.Sscanf(p, "%s %s", &method, &path)
		if _, pattern := mux.Handler(httptest.NewRequest(method, path, nil)); pattern == "" {
			t.Errorf("%s: no route", p)
		}
	}
}
