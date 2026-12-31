// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

package fido2

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/Privasys/idp/internal/tokens"
)

const (
	prodPlatform = "privasys-platform"
	testPlatform = "privasys-platform-test"
)

var (
	ownedApp = strings.Repeat("a", 32)
	otherApp = strings.Repeat("b", 32)
)

func (g *deregRig) grant(role string) {
	g.t.Helper()
	if err := g.db.GrantRole("admin", role, "test"); err != nil {
		g.t.Fatal(err)
	}
}

func (g *deregRig) post(h http.HandlerFunc, query string, body []byte, bearer string) (int, map[string]any) {
	req := httptest.NewRequest(http.MethodPost, "/x"+query, bytes.NewReader(body))
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	rec := httptest.NewRecorder()
	h(rec, req)
	var out map[string]any
	_ = json.NewDecoder(rec.Body).Decode(&out)
	return rec.Code, out
}

func policyRequest(app string) map[string]any {
	doc := `{"v":1,"app_id":"` + app + `","seq":1}`
	sum := sha256.Sum256([]byte(doc))
	return map[string]any{"operation": "app_policy", "handle": "app:" + app + ":policy",
		"target": hex.EncodeToString(sum[:]), "policy_version": 1, "document": doc}
}

// beginOne opens one approval, asked for with a bearer holding `roles`.
func (g *deregRig) beginOne(req map[string]any, audience string, roles ...string) map[string]any {
	g.t.Helper()
	req["binding_version"] = 2
	if audience != "" {
		req["audience"] = audience
	}
	body, _ := json.Marshal(req)
	code, out := g.post(g.h.VaultApprovalBegin(g.issuer, prodPlatform), "", body, g.token(prodPlatform, roles...))
	if code != http.StatusOK {
		g.t.Fatalf("begin: %d %v", code, out)
	}
	return out
}

func (g *deregRig) completeOne(begin map[string]any, assertion []byte, query string) (int, map[string]any) {
	return g.post(g.h.VaultApprovalComplete(g.issuer, prodPlatform),
		"?challenge="+url.QueryEscape(begin["vault_op"].(string))+query, assertion, "")
}

func (g *deregRig) beginBatch(audience string, apps ...string) map[string]any {
	g.t.Helper()
	entries := []map[string]any{}
	for _, a := range apps {
		entries = append(entries, policyRequest(a))
	}
	body, _ := json.Marshal(map[string]any{"label": "Roll", "binding_version": 2, "audience": audience, "entries": entries})
	code, out := g.post(g.h.VaultApprovalBatchBegin(g.issuer), "", body, g.token(prodPlatform))
	if code != http.StatusOK {
		g.t.Fatalf("batch begin: %d %v", code, out)
	}
	return out
}

func (g *deregRig) completeBatch(begin map[string]any) int {
	code, _ := g.post(g.h.VaultApprovalBatchComplete(g.issuer, prodPlatform),
		"?challenge="+url.QueryEscape(begin["batch_id"].(string)), g.sign(begin), "")
	return code
}

func claimsOf(t *testing.T, tok string) map[string]any {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(strings.Split(tok, ".")[1])
	if err != nil {
		t.Fatal(err)
	}
	var c map[string]any
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	return c
}

// wantOwner checks the claim, and that a token never carries roles.
func wantOwner(t *testing.T, tok, app string) {
	t.Helper()
	c := claimsOf(t, tok)
	got, has := c[tokens.ClaimAppOwner]
	if has != (app != "") || (has && got != app) {
		t.Errorf("app_owner = %v (present %t), want %q", got, has, app)
	}
	if _, has := c["roles"]; has {
		t.Error("an approval token carries roles")
	}
}

func TestAppOwnerIsStatedForTheOwnerOnly(t *testing.T) {
	servesTestPlatform(t)
	owner := prodPlatform + ":app:" + ownedApp + ":owner"
	for name, c := range map[string]struct {
		roles    []string
		audience string
		want     string
	}{
		"owner":                        {[]string{owner}, prodPlatform, ownedApp},
		"owner, default audience":      {[]string{owner}, "", ownedApp},
		"no role":                      {nil, prodPlatform, ""},
		"every other role of the app":  {[]string{owner[:len(owner)-5] + "admin", owner[:len(owner)-5] + "approver", owner[:len(owner)-5] + "key-owner"}, prodPlatform, ""},
		"platform admin":               {[]string{prodPlatform + ":admin", prodPlatform + ":owner"}, prodPlatform, ""},
		"owner of another app":         {[]string{prodPlatform + ":app:" + otherApp + ":owner"}, prodPlatform, ""},
		"test owner, production token": {[]string{testPlatform + ":app:" + ownedApp + ":owner"}, prodPlatform, ""},
		"production owner, test token": {[]string{owner}, testPlatform, ""},
		"test owner, test token":       {[]string{testPlatform + ":app:" + ownedApp + ":owner"}, testPlatform, ownedApp},
		"the role in another case":     {[]string{strings.ToUpper(owner)}, prodPlatform, ""},
	} {
		t.Run(name, func(t *testing.T) {
			g := newDeregRig(t)
			for _, r := range c.roles {
				g.grant(r)
			}
			b := g.beginOne(policyRequest(ownedApp), c.audience)
			code, out := g.completeOne(b, g.sign(b), "")
			if code != http.StatusOK {
				t.Fatalf("complete: %d %v", code, out)
			}
			tok := out["access_token"].(string)
			wantOwner(t, tok, c.want)
			if _, err := g.issuer.VerifyPlatformAccessToken(tok); err == nil {
				t.Error("an approval token verified as a platform bearer")
			}
		})
	}
}

// The answer is the role store's as the token is issued, whatever the
// request's bearer says and whatever was true at the request.
func TestAppOwnerIsAskedAtIssuance(t *testing.T) {
	owner := prodPlatform + ":app:" + ownedApp + ":owner"
	g := newDeregRig(t)
	g.grant(owner)
	b := g.beginOne(policyRequest(ownedApp), prodPlatform, owner)
	if held, err := g.db.RevokeRole("admin", owner); err != nil || !held {
		t.Fatalf("revoke: %t %v", held, err)
	}
	_, out := g.completeOne(b, g.sign(b), "")
	wantOwner(t, out["access_token"].(string), "")

	// The other way: granted between the request and the answer.
	b = g.beginOne(policyRequest(ownedApp), prodPlatform)
	g.grant(owner)
	_, out = g.completeOne(b, g.sign(b), "")
	wantOwner(t, out["access_token"].(string), ownedApp)
}

func TestAppOwnerFollowsTheStoredRequest(t *testing.T) {
	naming := func(g *deregRig, b map[string]any, app string) ([]byte, string) {
		var a map[string]any
		_ = json.Unmarshal(g.sign(b), &a)
		a["operation"], a["handle"], a["app_owner"] = "app_policy", "app:"+app+":policy", app
		out, _ := json.Marshal(a)
		return out, "&operation=app_policy&app_owner=" + app + "&handle=" + url.QueryEscape("app:"+app+":policy")
	}
	g := newDeregRig(t)
	g.grant(prodPlatform + ":app:" + ownedApp + ":owner")

	// Asked for another app; the answer names the owned one.
	b := g.beginOne(policyRequest(otherApp), prodPlatform)
	assertion, query := naming(g, b, ownedApp)
	code, out := g.completeOne(b, assertion, query)
	if code != http.StatusOK {
		t.Fatalf("complete: %d %v", code, out)
	}
	wantOwner(t, out["access_token"].(string), "")

	// Asked for the owned app; the answer names another.
	b = g.beginOne(policyRequest(ownedApp), prodPlatform)
	assertion, query = naming(g, b, otherApp)
	_, out = g.completeOne(b, assertion, query)
	wantOwner(t, out["access_token"].(string), ownedApp)
}

func TestAppOwnerIsForAppPoliciesOnly(t *testing.T) {
	g := newDeregRig(t)
	raw, err := os.ReadFile("../vaultbinding/testdata/app_approval_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		R struct {
			AppID      string `json:"app_id"`
			Target     string `json:"target"`
			RecoveryID string `json:"recovery_id"`
			TenantID   string `json:"tenant_id"`
			GranteeSub string `json:"grantee_sub"`
			TTLSeconds int64  `json:"ttl_seconds"`
			Reason     string `json:"reason"`
		} `json:"app_recovery"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	// The owner's approval of a recovery of the same app.
	r := v.R
	g.grant(prodPlatform + ":app:" + r.AppID + ":owner")
	b := g.beginOne(map[string]any{"operation": "app_recovery", "target": r.Target,
		"handle":   "app:" + r.AppID + ":recover:" + r.RecoveryID,
		"recovery": appRecovery{RecoveryID: r.RecoveryID, TenantID: r.TenantID, GranteeSub: r.GranteeSub, TTLSeconds: r.TTLSeconds, Reason: r.Reason}}, prodPlatform)
	code, out := g.completeOne(b, g.sign(b), "")
	if code != http.StatusOK {
		t.Fatalf("complete: %d %v", code, out)
	}
	wantOwner(t, out["access_token"].(string), "")

	// No other operation asks the role store at all, whatever its handle.
	g.h.hasRole = func(string, string) (bool, error) { t.Error("the role store was asked"); return true, nil }
	for _, op := range []string{"", "promote", "export", "delete", "app_recovery", "member_destroyed", "APP_POLICY"} {
		if got, err := g.h.appOwnerClaim("admin", prodPlatform, op, "app:"+ownedApp+":policy"); got != "" || err != nil {
			t.Errorf("%q: %q %v", op, got, err)
		}
	}
	// An id no role is written for, and a handle that names no app.
	if got, err := g.h.appOwnerClaim("admin", prodPlatform, "app_policy", "app:"+strings.ToUpper(ownedApp)+":policy"); got != "" || err != nil {
		t.Errorf("another form of id: %q %v", got, err)
	}
	if _, err := g.h.appOwnerClaim("admin", prodPlatform, "app_policy", "vaults/x/k"); err == nil {
		t.Error("a handle that names no app: no error")
	}
}

func TestAppOwnerInABatchIsPerEntry(t *testing.T) {
	servesTestPlatform(t)
	for _, c := range []struct{ audience, role, want string }{
		{prodPlatform, prodPlatform, ownedApp},
		{"", prodPlatform, ownedApp},
		{testPlatform, prodPlatform, ""},
	} {
		g := newDeregRig(t)
		g.grant(c.role + ":app:" + ownedApp + ":owner")
		b := g.beginBatch(c.audience, otherApp, ownedApp)
		if code := g.completeBatch(b); code != http.StatusOK {
			t.Fatalf("complete: %d", code)
		}
		res, ok := g.h.vaultBatches.take(b["batch_id"].(string), "admin")
		if !ok || len(res.tokens) != 2 {
			t.Fatalf("tokens: %t %d", ok, len(res.tokens))
		}
		for _, tok := range res.tokens {
			want := ""
			if tok.Handle == "app:"+ownedApp+":policy" {
				want = c.want
			}
			wantOwner(t, tok.AccessToken, want)
		}
	}
}

// A lookup that fails issues nothing: a token without the claim always says
// "not an owner".
func TestAFailedOwnerLookupIssuesNoToken(t *testing.T) {
	g := newDeregRig(t)
	g.grant(prodPlatform + ":app:" + ownedApp + ":owner")

	// One entry of a batch, the last one: no token for any.
	real := g.h.hasRole
	asked := 0
	g.h.hasRole = func(user, role string) (bool, error) {
		if asked++; strings.Contains(role, otherApp) {
			return false, errors.New("lookup failed")
		}
		return real(user, role)
	}
	b := g.beginBatch(prodPlatform, ownedApp, otherApp)
	if code := g.completeBatch(b); code != http.StatusInternalServerError || asked != 2 {
		t.Fatalf("batch: %d after %d lookups", code, asked)
	}
	if _, ok := g.h.vaultBatches.take(b["batch_id"].(string), "admin"); ok {
		t.Fatal("a batch with a failed lookup left tokens")
	}
	g.h.hasRole = real

	// The role store itself failing.
	b = g.beginOne(policyRequest(ownedApp), prodPlatform)
	assertion := g.sign(b)
	if _, err := g.db.Exec(`DROP TABLE roles`); err != nil {
		t.Fatal(err)
	}
	code, out := g.completeOne(b, assertion, "")
	if code != http.StatusInternalServerError || out["access_token"] != nil {
		t.Fatalf("single: %d %v", code, out)
	}
	if _, ok := g.h.vaultResults.take(b["vault_op"].(string), "admin"); ok {
		t.Fatal("a failed lookup left a token")
	}
}

// servesTestPlatform makes the test platform one this IdP serves.
func servesTestPlatform(t *testing.T) {
	tokens.SetPlatformAudiences([]string{testPlatform})
	t.Cleanup(func() { tokens.SetPlatformAudiences(nil) })
}
