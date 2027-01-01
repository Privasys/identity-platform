// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package admin

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestRoleHolders(t *testing.T) {
	db, _ := exportRig(t)
	if err := db.AddServiceAccount("svc-1", "a tool", "k1", "pem", []string{"privasys-platform"}); err != nil {
		t.Fatal(err)
	}
	for user, role := range map[string]string{
		"acct-1": "privasys-platform:admin", "svc-1": "privasys-platform:admin", "acct-2": "privasys-platform-test:admin",
	} {
		if err := db.GrantRole(user, role, "test"); err != nil {
			t.Fatal(err)
		}
	}
	h := HandleListRoles(db, testAdminToken)
	get := func(query string) (int, string) {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, operatorsRequest("GET", "/admin/roles?"+query, nil))
		return w.Code, strings.TrimSpace(w.Body.String())
	}
	for query, want := range map[string]string{
		"role=privasys-platform:admin":      `{"holders":[{"user_id":"acct-1","service_account":false},{"user_id":"svc-1","service_account":true}],"role":"privasys-platform:admin"}`,
		"role=privasys-platform:monitoring": `{"holders":[],"role":"privasys-platform:monitoring"}`,
		"user_id=acct-2":                    `{"roles":["privasys-platform-test:admin"],"user_id":"acct-2"}`,
	} {
		if code, body := get(query); code != http.StatusOK || body != want {
			t.Errorf("%s: %d %s", query, code, body)
		}
	}
	for _, query := range []string{"", "role=", "user_id=acct-1&role=privasys-platform:admin"} {
		if code, _ := get(query); code != http.StatusBadRequest {
			t.Errorf("%q: %d", query, code)
		}
	}
	for _, role := range []string{
		"privasys-platform:app:" + exportApp + ":admin", "privasys-platform:account:" + exportApp + ":admin",
		"privasys-platform:app:" + exportApp + ":exporter", "privasys-platform:idp-app-roles", "privasys-platform:admins",
		"admin", ":admin", "privasys-platform:admin\n", "privasys-platform:Admin", "%",
	} {
		if code, body := get("role=" + url.QueryEscape(role)); code != http.StatusBadRequest || strings.Contains(body, "acct") {
			t.Errorf("%q: %d %s", role, code, body)
		}
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/admin/roles?role=privasys-platform:admin", nil))
	if w.Code != http.StatusUnauthorized {
		t.Errorf("without the token: %d", w.Code)
	}
}
