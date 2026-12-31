// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package oidc

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Privasys/idp/internal/clients"
	"github.com/Privasys/idp/internal/store"
	"github.com/Privasys/idp/internal/tokens"
)

// RFC 7636 PKCE test vector (also used in TestPKCE).
const (
	testPKCEVerifier  = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	testPKCEChallenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
)

func newDeviceTestEnv(t *testing.T) (*clients.Registry, *store.DB, *tokens.Issuer) {
	t.Helper()
	dir := t.TempDir()
	db, err := store.Open(filepath.Join(dir, "idp.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { db.Close() })

	iss, err := tokens.NewIssuer(filepath.Join(dir, "key.pem"), "https://privasys.id")
	if err != nil {
		t.Fatalf("NewIssuer: %v", err)
	}

	reg := clients.NewRegistry(db)
	loadTestSubjectRoot(t, dir, db, iss, reg)
	if _, err := reg.RegisterWithID("privasys-cli", "Privasys CLI",
		[]string{"https://privasys.id/device"}, "", []string{"email", "name"}); err != nil {
		t.Fatalf("register client: %v", err)
	}
	return reg, db, iss
}

func postForm(t *testing.T, h http.HandlerFunc, path string, form url.Values) (int, map[string]interface{}) {
	t.Helper()
	req := httptest.NewRequest("POST", path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var body map[string]interface{}
	json.NewDecoder(rec.Body).Decode(&body)
	return rec.Code, body
}

// simulateWalletApproval reproduces what the FIDO2 completion handler does:
// it mints the authorization code from the AuthSession and marks the session
// authenticated. This is the same path the wallet drives over the relay.
// The user row must already exist (FIDO2 registration creates it in the real
// flow); refresh_tokens has a foreign key to users.
func simulateWalletApproval(t *testing.T, db *store.DB, codes *CodeStore, sessions *SessionStore, deviceCode string, devices *DeviceStore, userID string) {
	t.Helper()
	if _, err := db.Exec("INSERT OR IGNORE INTO users (user_id) VALUES (?)", userID); err != nil {
		t.Fatalf("create user: %v", err)
	}
	da, _ := devices.GetByDeviceCode(deviceCode)
	session, _ := sessions.Get(da.SessionID)
	authCode := codes.Create(&AuthCode{
		ClientID:            session.ClientID,
		RedirectURI:         session.RedirectURI,
		UserID:              userID,
		Scope:               session.Scope,
		Nonce:               session.Nonce,
		CodeChallenge:       session.CodeChallenge,
		CodeChallengeMethod: session.CodeChallengeMethod,
		AuthTime:            time.Now(),
	})
	sessions.Complete(da.SessionID, userID, authCode)
}

func TestDeviceFlowEndToEnd(t *testing.T) {
	reg, db, iss := newDeviceTestEnv(t)
	codes := NewCodeStore()
	sessions := NewSessionStore()
	devices := NewDeviceStore()

	devHandler := HandleDeviceAuthorization(reg, sessions, devices, "https://privasys.id", nil)
	tokenHandler := HandleToken(reg, codes, devices, sessions, iss, db, nil, nil)

	// 1. Begin device authorization.
	code, body := postForm(t, devHandler, "/device_authorization", url.Values{
		"client_id":      {"privasys-cli"},
		"scope":          {"openid email profile offline_access"},
		"code_challenge": {testPKCEChallenge},
		"agent_name":     {"Claude Code"},
	})
	if code != http.StatusOK {
		t.Fatalf("device_authorization: expected 200, got %d (%v)", code, body)
	}
	deviceCode, _ := body["device_code"].(string)
	userCode, _ := body["user_code"].(string)
	if deviceCode == "" || userCode == "" {
		t.Fatalf("missing device_code/user_code in %v", body)
	}
	if !strings.Contains(userCode, "-") {
		t.Errorf("user_code should be grouped (XXXX-XXXX), got %q", userCode)
	}
	if vc, _ := body["verification_uri"].(string); vc != "https://privasys.id/device" {
		t.Errorf("verification_uri = %q", vc)
	}
	if qr, _ := body["qr_payload"].(string); !strings.HasPrefix(qr, "https://privasys.id/scp?p=") {
		t.Errorf("qr_payload = %q", qr)
	}

	// Disable poll rate-limiting for the rest of the test.
	da, _ := devices.GetByDeviceCode(deviceCode)
	da.Interval = 0

	poll := func() (int, map[string]interface{}) {
		return postForm(t, tokenHandler, "/token", url.Values{
			"grant_type":    {"urn:ietf:params:oauth:grant-type:device_code"},
			"device_code":   {deviceCode},
			"client_id":     {"privasys-cli"},
			"code_verifier": {testPKCEVerifier},
		})
	}

	// 2. Poll before approval -> authorization_pending.
	c, b := poll()
	if c != http.StatusBadRequest || b["error"] != "authorization_pending" {
		t.Fatalf("expected authorization_pending, got %d %v", c, b)
	}

	// 3. Wallet approves.
	simulateWalletApproval(t, db, codes, sessions, deviceCode, devices, "user-xyz")

	// 4. Poll after approval -> tokens.
	c, b = poll()
	if c != http.StatusOK {
		t.Fatalf("expected 200 with tokens, got %d %v", c, b)
	}
	if _, ok := b["access_token"].(string); !ok {
		t.Errorf("missing access_token in %v", b)
	}
	if _, ok := b["id_token"].(string); !ok {
		t.Errorf("missing id_token in %v", b)
	}
	if _, ok := b["refresh_token"].(string); !ok {
		t.Errorf("offline_access requested but no refresh_token in %v", b)
	}

	// 5. Replay the device_code -> expired_token (single-use).
	c, b = poll()
	if c != http.StatusBadRequest || b["error"] != "expired_token" {
		t.Fatalf("expected expired_token on replay, got %d %v", c, b)
	}
}

func TestDeviceFlowPKCEMismatch(t *testing.T) {
	reg, db, iss := newDeviceTestEnv(t)
	codes := NewCodeStore()
	sessions := NewSessionStore()
	devices := NewDeviceStore()
	devHandler := HandleDeviceAuthorization(reg, sessions, devices, "https://privasys.id", nil)
	tokenHandler := HandleToken(reg, codes, devices, sessions, iss, db, nil, nil)

	_, body := postForm(t, devHandler, "/device_authorization", url.Values{
		"client_id":      {"privasys-cli"},
		"scope":          {"openid"},
		"code_challenge": {testPKCEChallenge},
	})
	deviceCode := body["device_code"].(string)
	da, _ := devices.GetByDeviceCode(deviceCode)
	da.Interval = 0
	simulateWalletApproval(t, db, codes, sessions, deviceCode, devices, "user-xyz")

	c, b := postForm(t, tokenHandler, "/token", url.Values{
		"grant_type":    {"urn:ietf:params:oauth:grant-type:device_code"},
		"device_code":   {deviceCode},
		"client_id":     {"privasys-cli"},
		"code_verifier": {"the-wrong-verifier"},
	})
	if c != http.StatusBadRequest || b["error"] != "invalid_grant" {
		t.Fatalf("expected invalid_grant for bad PKCE, got %d %v", c, b)
	}
}

func TestDeviceFlowDenied(t *testing.T) {
	reg, db, iss := newDeviceTestEnv(t)
	codes := NewCodeStore()
	sessions := NewSessionStore()
	devices := NewDeviceStore()
	devHandler := HandleDeviceAuthorization(reg, sessions, devices, "https://privasys.id", nil)
	tokenHandler := HandleToken(reg, codes, devices, sessions, iss, db, nil, nil)

	_, body := postForm(t, devHandler, "/device_authorization", url.Values{
		"client_id":      {"privasys-cli"},
		"scope":          {"openid"},
		"code_challenge": {testPKCEChallenge},
	})
	deviceCode := body["device_code"].(string)
	userCode := body["user_code"].(string)
	da, _ := devices.GetByDeviceCode(deviceCode)
	da.Interval = 0

	if !devices.Deny(userCode) {
		t.Fatal("Deny returned false")
	}

	c, b := postForm(t, tokenHandler, "/token", url.Values{
		"grant_type":    {"urn:ietf:params:oauth:grant-type:device_code"},
		"device_code":   {deviceCode},
		"client_id":     {"privasys-cli"},
		"code_verifier": {testPKCEVerifier},
	})
	if c != http.StatusBadRequest || b["error"] != "access_denied" {
		t.Fatalf("expected access_denied, got %d %v", c, b)
	}
}

func TestDeviceAuthorizationValidation(t *testing.T) {
	reg, _, _ := newDeviceTestEnv(t)
	sessions := NewSessionStore()
	devices := NewDeviceStore()
	devHandler := HandleDeviceAuthorization(reg, sessions, devices, "https://privasys.id", nil)

	// Unknown client.
	c, b := postForm(t, devHandler, "/device_authorization", url.Values{
		"client_id":      {"nope"},
		"code_challenge": {testPKCEChallenge},
	})
	if c != http.StatusBadRequest || b["error"] != "invalid_client" {
		t.Errorf("unknown client: got %d %v", c, b)
	}

	// Missing PKCE challenge.
	c, b = postForm(t, devHandler, "/device_authorization", url.Values{
		"client_id": {"privasys-cli"},
	})
	if c != http.StatusBadRequest || b["error"] != "invalid_request" {
		t.Errorf("missing code_challenge: got %d %v", c, b)
	}
}

func TestDeviceCodeSlowDown(t *testing.T) {
	reg, db, iss := newDeviceTestEnv(t)
	codes := NewCodeStore()
	sessions := NewSessionStore()
	devices := NewDeviceStore()
	devHandler := HandleDeviceAuthorization(reg, sessions, devices, "https://privasys.id", nil)
	tokenHandler := HandleToken(reg, codes, devices, sessions, iss, db, nil, nil)

	_, body := postForm(t, devHandler, "/device_authorization", url.Values{
		"client_id":      {"privasys-cli"},
		"scope":          {"openid"},
		"code_challenge": {testPKCEChallenge},
	})
	deviceCode := body["device_code"].(string)

	poll := func() (int, map[string]interface{}) {
		return postForm(t, tokenHandler, "/token", url.Values{
			"grant_type":    {"urn:ietf:params:oauth:grant-type:device_code"},
			"device_code":   {deviceCode},
			"client_id":     {"privasys-cli"},
			"code_verifier": {testPKCEVerifier},
		})
	}

	// First poll: allowed (pending). Second immediate poll: slow_down.
	if c, b := poll(); c != http.StatusBadRequest || b["error"] != "authorization_pending" {
		t.Fatalf("first poll: got %d %v", c, b)
	}
	if c, b := poll(); c != http.StatusBadRequest || b["error"] != "slow_down" {
		t.Fatalf("second immediate poll: expected slow_down, got %d %v", c, b)
	}
}

// A violation must not poison the authorization: the anchor and interval stay
// put, so the next on-schedule poll passes. The old behaviour (escalate +
// re-anchor on every violation) made one marginally-early poll unrecoverable
// for a fixed-interval client — it sat on authorization_pending forever, even
// after the wallet approved (observed live 2026-08-01).
func TestDeviceCodeSlowDownRecovers(t *testing.T) {
	d := &DeviceAuth{Interval: 5}

	if d.touchPoll() {
		t.Fatal("first poll must pass")
	}
	// Marginally early (jitter): within the 1s tolerance → NOT a violation.
	d.lastPolledAt = time.Now().Add(-4500 * time.Millisecond)
	if d.touchPoll() {
		t.Fatal("a poll 0.5s early is jitter, not misbehaviour")
	}
	// Genuinely early → slow_down, but the anchor must NOT move and the
	// interval must NOT grow.
	anchor := time.Now().Add(-1 * time.Second)
	d.lastPolledAt = anchor
	if !d.touchPoll() {
		t.Fatal("a poll 4s early must slow_down")
	}
	if !d.lastPolledAt.Equal(anchor) {
		t.Fatal("violation moved the anchor — one early poll becomes unrecoverable")
	}
	if d.Interval != 5 {
		t.Fatalf("violation escalated the interval to %d — a fixed-interval client can never catch up", d.Interval)
	}
	// The next on-schedule poll (a full interval after the anchor) passes.
	d.lastPolledAt = time.Now().Add(-5 * time.Second)
	if d.touchPoll() {
		t.Fatal("on-schedule poll after a violation must pass")
	}
}

func TestDeviceVerificationPageApprove(t *testing.T) {
	reg, db, iss := newDeviceTestEnv(t)
	codes := NewCodeStore()
	sessions := NewSessionStore()
	devices := NewDeviceStore()
	devHandler := HandleDeviceAuthorization(reg, sessions, devices, "https://privasys.id", nil)
	tokenHandler := HandleToken(reg, codes, devices, sessions, iss, db, nil, nil)
	lookupHandler := HandleDeviceLookup(devices, sessions)
	approveHandler := HandleDeviceApprove(iss, devices, sessions, codes)

	// Begin.
	_, body := postForm(t, devHandler, "/device_authorization", url.Values{
		"client_id":      {"privasys-cli"},
		"scope":          {"openid email profile offline_access"},
		"code_challenge": {testPKCEChallenge},
		"agent_name":     {"Claude Code"},
	})
	deviceCode := body["device_code"].(string)
	userCode := body["user_code"].(string)
	da, _ := devices.GetByDeviceCode(deviceCode)
	da.Interval = 0

	// Lookup shows consent details, status pending.
	rec := httptest.NewRecorder()
	lookupHandler.ServeHTTP(rec, httptest.NewRequest("GET", "/device/lookup?user_code="+url.QueryEscape(userCode), nil))
	var lk map[string]interface{}
	json.NewDecoder(rec.Body).Decode(&lk)
	if lk["client_name"] != "Privasys CLI" || lk["requested_by"] != "Claude Code" || lk["status"] != "pending" {
		t.Fatalf("lookup: %v", lk)
	}

	// The user authenticates on the page (here: mint a token directly) and approves.
	if _, err := db.Exec("INSERT OR IGNORE INTO users (user_id) VALUES (?)", "user-page"); err != nil {
		t.Fatal(err)
	}
	userTok, err := iss.IssueAccessToken("user-page", "privasys-platform", nil, map[string]string{"email": "u@example.com"})
	if err != nil {
		t.Fatal(err)
	}
	areq := httptest.NewRequest("POST", "/device/approve", strings.NewReader(`{"user_code":"`+userCode+`"}`))
	areq.Header.Set("Authorization", "Bearer "+userTok)
	arec := httptest.NewRecorder()
	approveHandler.ServeHTTP(arec, areq)
	if arec.Code != http.StatusOK {
		t.Fatalf("approve: %d %s", arec.Code, arec.Body.String())
	}

	// Lookup now approved.
	rec = httptest.NewRecorder()
	lookupHandler.ServeHTTP(rec, httptest.NewRequest("GET", "/device/lookup?user_code="+url.QueryEscape(userCode), nil))
	lk = map[string]interface{}{}
	json.NewDecoder(rec.Body).Decode(&lk)
	if lk["status"] != "approved" {
		t.Fatalf("expected approved, got %v", lk["status"])
	}

	// Device poll yields tokens, and the email attribute carried through.
	c, b := postForm(t, tokenHandler, "/token", url.Values{
		"grant_type":    {"urn:ietf:params:oauth:grant-type:device_code"},
		"device_code":   {deviceCode},
		"client_id":     {"privasys-cli"},
		"code_verifier": {testPKCEVerifier},
	})
	if c != http.StatusOK {
		t.Fatalf("poll: %d %v", c, b)
	}
	at, _ := b["access_token"].(string)
	claims, _ := Claims(at)
	if claims["sub"] != "user-page" {
		t.Errorf("token sub = %v", claims["sub"])
	}
	if id, err := Claims(b["id_token"].(string)); err != nil || id["auth_time"] != nil {
		t.Errorf("approved on the page: auth_time %v (%v), want none", id["auth_time"], err)
	}
}

func TestDeviceVerificationPageDeny(t *testing.T) {
	reg, db, iss := newDeviceTestEnv(t)
	codes := NewCodeStore()
	sessions := NewSessionStore()
	devices := NewDeviceStore()
	devHandler := HandleDeviceAuthorization(reg, sessions, devices, "https://privasys.id", nil)
	tokenHandler := HandleToken(reg, codes, devices, sessions, iss, db, nil, nil)
	denyHandler := HandleDeviceDeny(devices)

	_, body := postForm(t, devHandler, "/device_authorization", url.Values{
		"client_id":      {"privasys-cli"},
		"scope":          {"openid"},
		"code_challenge": {testPKCEChallenge},
	})
	deviceCode := body["device_code"].(string)
	userCode := body["user_code"].(string)
	da, _ := devices.GetByDeviceCode(deviceCode)
	da.Interval = 0

	drec := httptest.NewRecorder()
	denyHandler.ServeHTTP(drec, httptest.NewRequest("POST", "/device/deny", strings.NewReader(`{"user_code":"`+userCode+`"}`)))
	if drec.Code != http.StatusOK {
		t.Fatalf("deny: %d %s", drec.Code, drec.Body.String())
	}

	c, b := postForm(t, tokenHandler, "/token", url.Values{
		"grant_type":    {"urn:ietf:params:oauth:grant-type:device_code"},
		"device_code":   {deviceCode},
		"client_id":     {"privasys-cli"},
		"code_verifier": {testPKCEVerifier},
	})
	if c != http.StatusBadRequest || b["error"] != "access_denied" {
		t.Fatalf("expected access_denied, got %d %v", c, b)
	}
}

// Claims decodes a JWT payload without verifying (test helper mirror).
func Claims(token string) (map[string]interface{}, error) {
	parts := strings.Split(token, ".")
	if len(parts) < 2 {
		return nil, fmt.Errorf("not a jwt")
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, err
	}
	var m map[string]interface{}
	return m, json.Unmarshal(raw, &m)
}

func TestUserCodeFormatAndNormalize(t *testing.T) {
	uc := generateUserCode()
	if len(uc) != userCodeLen {
		t.Fatalf("user code length = %d, want %d", len(uc), userCodeLen)
	}
	for _, r := range uc {
		if !strings.ContainsRune(userCodeAlphabet, r) {
			t.Errorf("user code %q contains out-of-alphabet rune %q", uc, r)
		}
	}
	display := formatUserCode(uc)
	if normalizeUserCode(display) != uc {
		t.Errorf("normalize(format(%q)) = %q, want %q", uc, normalizeUserCode(display), uc)
	}
	if normalizeUserCode("  ab-cd ef ") != "ABCDEF" {
		t.Errorf("normalizeUserCode failed: %q", normalizeUserCode("  ab-cd ef "))
	}
}

func TestSanitizeAgentName(t *testing.T) {
	if got := sanitizeAgentName("  Claude\tCode\n "); got != "ClaudeCode" {
		t.Errorf("control chars not stripped: %q", got)
	}
	long := strings.Repeat("x", 200)
	if got := sanitizeAgentName(long); len(got) > maxAgentNameLen {
		t.Errorf("agent name not capped: len=%d", len(got))
	}
	if got := sanitizeAgentName(""); got != "" {
		t.Errorf("empty should stay empty, got %q", got)
	}
}
