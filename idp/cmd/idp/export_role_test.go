// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package main

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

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
