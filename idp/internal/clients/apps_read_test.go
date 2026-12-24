// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package clients

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

const testMgmtToken = "mgmt-token-0123456789abcdef0123456789"

func readApps(t *testing.T, h http.HandlerFunc, id, auth string) (int, map[string]any) {
	t.Helper()
	req := httptest.NewRequest("GET", "/internal/clients/"+id+"/apps", nil)
	req.SetPathValue("id", id)
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	rec := httptest.NewRecorder()
	h(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

// The control plane reads a client's app ids, exactly as AppIDsOf gives them,
// and nothing else of the client.
func TestClientAppsRead(t *testing.T) {
	reg := newTestRegistry(t)
	if _, err := reg.RegisterWithID("site", "Site", []string{"https://s/cb"}, "secret-value", []string{"email"}); err != nil {
		t.Fatal(err)
	}
	if err := reg.SetAppIDs("site", []string{"AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}); err != nil {
		t.Fatal(err)
	}
	if _, err := reg.RegisterWithID("none", "None", []string{"https://n/cb"}, "", []string{"email"}); err != nil {
		t.Fatal(err)
	}
	h := HandleClientAppsRead(reg, testMgmtToken)

	code, out := readApps(t, h, "site", "Bearer "+testMgmtToken)
	if code != http.StatusOK || out["client_id"] != "site" || len(out) != 2 {
		t.Fatalf("read: %d %v", code, out)
	}
	ids, _ := out["app_ids"].([]any)
	want := reg.AppIDsOf("site")
	if len(ids) != len(want) || len(want) != 2 {
		t.Fatalf("app ids %v, want %v", ids, want)
	}
	for i := range want {
		if ids[i] != want[i] {
			t.Fatalf("app ids %v, want %v", ids, want)
		}
	}
	if code, out := readApps(t, h, "none", "Bearer "+testMgmtToken); code != http.StatusOK || len(out["app_ids"].([]any)) != 0 {
		t.Fatalf("a client with no apps: %d %v", code, out)
	}
	for _, id := range []string{"nobody", "origin:https://shop.example"} {
		if code, _ := readApps(t, h, id, "Bearer "+testMgmtToken); code != http.StatusNotFound {
			t.Fatalf("%s: %d", id, code)
		}
	}
}

// A missing or wrong token is refused, and with no token configured every
// call is refused (never open).
func TestClientAppsReadRefusesWithoutTheToken(t *testing.T) {
	reg := newTestRegistry(t)
	if _, err := reg.RegisterWithID("site", "Site", []string{"https://s/cb"}, "", []string{"email"}); err != nil {
		t.Fatal(err)
	}
	h := HandleClientAppsRead(reg, testMgmtToken)
	for _, auth := range []string{"", "Bearer wrong", "Bearer " + testMgmtToken + "x", testMgmtToken, "Basic " + testMgmtToken} {
		if code, _ := readApps(t, h, "site", auth); code != http.StatusUnauthorized {
			t.Errorf("auth %q: %d", auth, code)
		}
	}
	open := HandleClientAppsRead(reg, "")
	for _, auth := range []string{"", "Bearer ", "Bearer anything"} {
		if code, _ := readApps(t, open, "site", auth); code != http.StatusUnauthorized {
			t.Errorf("no token configured, auth %q: %d", auth, code)
		}
	}
}

// resolve-rp is on the same check: a missing or wrong token is refused, and
// with no token configured every call is refused (it used to open).
func TestResolveRPRefusesWithoutTheToken(t *testing.T) {
	reg := newTestRegistry(t)
	call := func(h http.HandlerFunc, auth string) int {
		req := httptest.NewRequest("GET", "/internal/clients/resolve-rp?rp_id=nobody", nil)
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		rec := httptest.NewRecorder()
		h(rec, req)
		return rec.Code
	}
	h := HandleResolveRP(reg, testMgmtToken)
	for _, auth := range []string{"", "Bearer wrong", "Basic " + testMgmtToken, "Xearer " + testMgmtToken} {
		if code := call(h, auth); code != http.StatusUnauthorized {
			t.Errorf("auth %q: %d", auth, code)
		}
	}
	if code := call(h, "Bearer "+testMgmtToken); code != http.StatusNotFound {
		t.Fatalf("the right token: %d", code)
	}
	open := HandleResolveRP(reg, "")
	for _, auth := range []string{"", "Bearer ", "Bearer anything"} {
		if code := call(open, auth); code != http.StatusUnauthorized {
			t.Errorf("no token configured, auth %q: %d", auth, code)
		}
	}
}
