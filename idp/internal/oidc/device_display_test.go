// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package oidc

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// The vector shared with the wallet.
func TestDeviceDigestVector(t *testing.T) {
	d := DeviceDisplay{
		ClientName: "Privasys CLI", UserCode: "B33D-PGJL", Platform: "privasys-platform-test",
		StartedIP: "203.0.113.7", Access: DeviceAccessPlatformAccount,
	}
	if got := d.Digest(); got != deviceDigestVector {
		t.Fatalf("digest %s", got)
	}
}

const deviceDigestVector = "vYoizF3saikq--Ta4lO3X9CwfnJLvfAM22tk0l53spI"

func TestDeviceDisplayRefusesLineBreaks(t *testing.T) {
	for _, d := range []DeviceDisplay{
		{ClientName: "Privasys\nCLI", UserCode: "A", Platform: "p", StartedIP: "i", Access: "a"},
		{ClientName: "c", UserCode: "A", Platform: "p\r", StartedIP: "i", Access: "a"},
	} {
		if d.check() == nil {
			t.Fatalf("accepted %q", d)
		}
	}
}

func startDevice(t *testing.T, scope string) (devHandler, lookup http.HandlerFunc, ss *SessionStore, devices *DeviceStore, userCode, sessionID string) {
	reg, _, _ := newDeviceTestEnv(t)
	ss, devices = NewSessionStore(), NewDeviceStore()
	devHandler = HandleDeviceAuthorization(reg, ss, devices, "https://privasys.id", nil)
	_, body := postForm(t, devHandler, "/device_authorization", url.Values{
		"client_id": {"privasys-cli"}, "scope": {scope}, "code_challenge": {testPKCEChallenge},
	})
	userCode = body["user_code"].(string)
	da, _ := devices.GetByUserCode(userCode)
	return devHandler, HandleDeviceLookup(devices, ss), ss, devices, userCode, da.SessionID
}

func TestDeviceRequestStatesTheCard(t *testing.T) {
	reg, _, _ := newDeviceTestEnv(t)
	_, lookup, ss, _, userCode, sid := startDevice(t, "openid audience:privasys-platform-test")
	rec := httptest.NewRecorder()
	HandleSessionRequest(reg, ss)(rec, httptest.NewRequest("GET", "/session/request?session_id="+sid, nil))
	var out map[string]any
	json.Unmarshal(rec.Body.Bytes(), &out)
	started, _ := out["started_from"].(map[string]any)
	if out["user_code"] != userCode || out["platform"] != "privasys-platform-test" || out["access"] != DeviceAccessPlatformAccount ||
		started == nil || started["ip"] == "" || out["client_name"] != "Privasys CLI" {
		t.Fatalf("request: %v", out)
	}
	// The digest privasys.id checks is the one over what the wallet reads.
	want := DeviceDisplay{ClientName: "Privasys CLI", UserCode: userCode, Platform: "privasys-platform-test",
		StartedIP: started["ip"].(string), Access: DeviceAccessPlatformAccount}.Digest()
	if got, device := ss.DeviceDigestOf(sid); !device || got != want {
		t.Fatalf("digest %s, want %s", got, want)
	}
	if _, device := ss.DeviceDigestOf("not-a-session"); device {
		t.Fatal("an unknown session is a device sign-in")
	}
	// The verification page reads the same facts.
	rec = httptest.NewRecorder()
	lookup(rec, httptest.NewRequest("GET", "/device/lookup?user_code="+url.QueryEscape(userCode), nil))
	var lk map[string]any
	json.Unmarshal(rec.Body.Bytes(), &lk)
	if lk["user_code"] != userCode || lk["platform"] != "privasys-platform-test" || lk["access"] != DeviceAccessPlatformAccount {
		t.Fatalf("lookup: %v", lk)
	}
}

func TestDeviceApproveNeedsAFreshSignInAndIsSingleUse(t *testing.T) {
	_, db, iss := newDeviceTestEnv(t)
	_, _, ss, devices, userCode, _ := startDevice(t, "openid")
	db.Exec("INSERT OR IGNORE INTO users (user_id) VALUES (?)", "u1")
	approve := HandleDeviceApprove(iss, devices, ss, NewCodeStore())
	tok, err := iss.IssueAccessToken("u1", "privasys-platform", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	post := func() int {
		req := httptest.NewRequest("POST", "/device/approve", strings.NewReader(`{"user_code":"`+userCode+`"}`))
		req.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		approve(rec, req)
		return rec.Code
	}
	// A token in hand from earlier: refused.
	deviceNow = func() time.Time { return time.Now().Add(10 * time.Minute) }
	code := post()
	deviceNow = time.Now
	if code != http.StatusUnauthorized {
		t.Fatalf("an old token approved: %d", code)
	}
	if code := post(); code != http.StatusOK {
		t.Fatalf("a fresh sign-in: %d", code)
	}
	if code := post(); code != http.StatusConflict {
		t.Fatalf("a second approval: %d", code)
	}
}

func TestDeviceApproveAfterDenyRefused(t *testing.T) {
	_, db, iss := newDeviceTestEnv(t)
	_, _, ss, devices, userCode, _ := startDevice(t, "openid")
	db.Exec("INSERT OR IGNORE INTO users (user_id) VALUES (?)", "u1")
	devices.Deny(userCode)
	tok, _ := iss.IssueAccessToken("u1", "privasys-platform", nil, nil)
	req := httptest.NewRequest("POST", "/device/approve", strings.NewReader(`{"user_code":"`+userCode+`"}`))
	req.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	HandleDeviceApprove(iss, devices, ss, NewCodeStore())(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("approval after a refusal: %d", rec.Code)
	}
}

func TestDeviceGrantOnlyForDeviceClients(t *testing.T) {
	reg, _, _ := newDeviceTestEnv(t)
	if _, err := reg.RegisterWithID("some-app", "Some App", []string{"https://app.example/cb"}, "", []string{"email"}); err != nil {
		t.Fatal(err)
	}
	h := HandleDeviceAuthorization(reg, NewSessionStore(), NewDeviceStore(), "https://privasys.id", nil)
	code, body := postForm(t, h, "/device_authorization", url.Values{
		"client_id": {"some-app"}, "scope": {"openid"}, "code_challenge": {testPKCEChallenge},
	})
	if code != http.StatusBadRequest || body["error"] != "unauthorized_client" {
		t.Fatalf("an app's client started a device sign-in: %d %v", code, body)
	}
	if code, _ := postForm(t, h, "/device_authorization", url.Values{
		"client_id": {"privasys-cli"}, "scope": {"openid"}, "code_challenge": {testPKCEChallenge},
	}); code != http.StatusOK {
		t.Fatalf("the CLI: %d", code)
	}
}
