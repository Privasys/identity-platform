// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package fido2

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Privasys/idp/internal/tokens"
	"github.com/Privasys/idp/internal/vaultbinding"
)

func TestContextAppIDMustBeTheHandlesApp(t *testing.T) {
	const app = "304e0fe62f80473aa8c768916de8db65"
	const dashed = "304e0fe6-2f80-473a-a8c7-68916de8db65"
	const other = "fedcba9876543210fedcba9876543210"
	for _, c := range []struct {
		op, handle, appID string
		ok                bool
	}{
		{"promote", "apps.privasys.org/" + app + "/storage-kek/v3", app, true},
		{"promote", "apps.privasys.org/" + app + "/storage-kek/v3", strings.ToUpper(dashed), true},
		{"promote", "apps.privasys.org/" + app + "/storage-kek/v3", "", true},
		{"promote", "apps.privasys.org/" + app + "/storage-kek/v3", other, false},
		{"app_policy", "app:" + app + ":policy", other, false},
		{"app_policy", "app:" + app + ":policy", app, true},
		{"av_genesis", dashed, app, true},
		{"av_genesis", dashed, other, false},
		// A handle that names no app: nothing to compare with.
		{"promote", "vaults/kv1/k", other, true},
	} {
		err := checkContextAppID(c.op, c.handle, c.appID)
		if (err == nil) != c.ok {
			t.Errorf("%s %s app_id %q: err %v, want ok=%t", c.op, c.handle, c.appID, err, c.ok)
		}
	}
}

// At begin: another app's app_id is a 400, and the app's own is accepted with
// its app_name kept from the wallet's summary and from the push.
func TestVaultApprovalBeginContext(t *testing.T) {
	g := newDeregRig(t)
	raw, err := os.ReadFile("../vaultbinding/testdata/app_approval_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		AppPolicy struct {
			AppID    string `json:"app_id"`
			Document string `json:"document"`
			Seq      uint64 `json:"seq"`
			Target   string `json:"target"`
		} `json:"app_policy"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	a := v.AppPolicy
	tok, err := g.issuer.IssueAccessTokenAsserted("admin", "privasys-platform", "", nil, nil, tokens.Asserted{}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	begin := func(appID string) *httptest.ResponseRecorder {
		body, _ := json.Marshal(map[string]any{
			"operation": string(vaultbinding.BindAppPolicy), "binding_version": 2,
			"handle": "app:" + a.AppID + ":policy", "target": a.Target, "policy_version": a.Seq, "document": a.Document,
			"context": map[string]string{"app_id": appID, "app_name": "Someone Else's Bank"},
		})
		r := httptest.NewRequest("POST", "/fido2/vault-approval/begin", bytes.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		g.h.VaultApprovalBegin(g.issuer, "privasys-platform")(rec, r)
		return rec
	}

	if rec := begin("fedcba9876543210fedcba9876543210"); rec.Code != http.StatusBadRequest ||
		!strings.Contains(rec.Body.String(), "context.app_id") {
		t.Fatalf("another app's app_id: %d %s", rec.Code, rec.Body.String())
	}

	rec := begin(a.AppID)
	if rec.Code != http.StatusOK {
		t.Fatalf("the app's own app_id: %d %s", rec.Code, rec.Body.String())
	}
	var out struct {
		VaultOp string `json:"vault_op"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || out.VaultOp == "" {
		t.Fatalf("begin answer: %s", rec.Body.String())
	}
	pend := httptest.NewRecorder()
	g.h.VaultApprovalPending(g.issuer)(pend, httptest.NewRequest("GET", "/fido2/vault-approval/pending?challenge="+out.VaultOp, nil))
	if pend.Code != http.StatusOK || !strings.Contains(pend.Body.String(), a.AppID) {
		t.Fatalf("pending: %d %s", pend.Code, pend.Body.String())
	}
	if strings.Contains(pend.Body.String(), "app_name") || strings.Contains(pend.Body.String(), "Someone Else") {
		t.Fatalf("the initiator's app_name reached the wallet: %s", pend.Body.String())
	}
}

// A batch entry is held to the same rule, and its app_name is dropped.
func TestVaultBatchContextAppID(t *testing.T) {
	a := testVaultIdentity(t, 1)
	ids := []vaultbinding.VaultIdentity{a}
	m := []string{a.MemberID}
	hex64 := strings.Repeat("ab", 32)
	const app = "304e0fe62f80473aa8c768916de8db65"
	entry := func(appID string) vaultBatchEntry {
		return vaultBatchEntry{Operation: "promote", Handle: "apps.privasys.org/" + app + "/storage-kek/v3", Target: hex64, Members: m,
			Context: vaultBatchContext{AppID: appID, AppName: "Someone Else's Bank"}}
	}
	if _, err := validateVaultBatchEntries("L", []vaultBatchEntry{entry("fedcba9876543210fedcba9876543210")}, ids); err == nil {
		t.Fatal("another app's app_id: accepted")
	}
	out, err := validateVaultBatchEntries("L", []vaultBatchEntry{entry(app)}, ids)
	if err != nil {
		t.Fatal(err)
	}
	if out[0].Context.AppName != "" {
		t.Fatalf("app_name kept: %+v", out[0].Context)
	}
}
