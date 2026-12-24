// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package fido2

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Privasys/idp/internal/tokens"
	"github.com/Privasys/idp/internal/vaultbinding"
)

const (
	testTargetProfile   = `{"egress":["api.example.org:443"],"ingress":"gateway"}`
	testCurrentProfiles = `[{"egress":[],"ingress":"gateway"}]`
)

// A promote's profile context is passed on as the text it came as; on another
// operation, over the bound, or not of its shape, it is dropped.
func TestProfileContext(t *testing.T) {
	tp, cp := profileContext("promote", testTargetProfile, testCurrentProfiles)
	if tp != testTargetProfile || cp != testCurrentProfiles {
		t.Fatalf("promote: %q %q", tp, cp)
	}
	if tp, cp := profileContext("", testTargetProfile, testCurrentProfiles); tp != testTargetProfile || cp != testCurrentProfiles {
		t.Fatalf("an empty operation is a promote: %q %q", tp, cp)
	}
	for _, op := range []string{"export", "update_policy_from", "reshare", "delete_after", string(vaultbinding.BindAppPolicy)} {
		if tp, cp := profileContext(op, testTargetProfile, testCurrentProfiles); tp != "" || cp != "" {
			t.Errorf("%s: kept %q %q", op, tp, cp)
		}
	}
	big := `{"x":"` + strings.Repeat("a", profileContextMaxBytes) + `"}`
	bigArr := `["` + strings.Repeat("a", profileContextMaxBytes) + `"]`
	for name, c := range map[string][2]string{
		"swapped shapes":   {testCurrentProfiles, testTargetProfile},
		"not JSON":         {`{"egress":`, `[1,`},
		"scalars":          {`"{}"`, `"[]"`},
		"null":             {`null`, `null`},
		"trailing garbage": {`{} x`, `[] x`},
		"over 64 KiB":      {big, bigArr},
	} {
		if tp, cp := profileContext("promote", c[0], c[1]); tp != "" || cp != "" {
			t.Errorf("%s: kept %q %q", name, tp, cp)
		}
	}
	// At the bound exactly, kept.
	edge := `{"x":"` + strings.Repeat("a", profileContextMaxBytes-8) + `"}`
	if tp, _ := profileContext("promote", edge, ""); tp != edge {
		t.Fatalf("at the bound (%d bytes): dropped", len(edge))
	}
}

// A batch's promote entry carries both fields to the wallet; another
// operation's are dropped.
func TestVaultBatchProfileContext(t *testing.T) {
	a := testVaultIdentity(t, 1)
	ids := []vaultbinding.VaultIdentity{a}
	m := []string{a.MemberID}
	hex64 := strings.Repeat("ab", 32)
	const app = "304e0fe62f80473aa8c768916de8db65"
	ctx := vaultBatchContext{AppID: app, TargetProfile: testTargetProfile, CurrentProfiles: testCurrentProfiles}
	out, err := validateVaultBatchEntries("L", []vaultBatchEntry{
		{Operation: "promote", Handle: "apps.privasys.org/" + app + "/storage-kek/v3", Target: hex64, Members: m, Context: ctx},
		{Operation: "delete_after", Handle: "apps.privasys.org/" + app + "/storage-kek/v2", SuccessorHandle: "apps.privasys.org/" + app + "/storage-kek/v4", Members: m, Context: ctx},
	}, ids)
	if err != nil {
		t.Fatal(err)
	}
	// The batch comes back sorted by handle: find each entry by its operation.
	by := map[string]vaultBatchEntry{}
	for _, e := range out {
		by[e.Operation] = e
	}
	if c := by["promote"].Context; c.TargetProfile != testTargetProfile || c.CurrentProfiles != testCurrentProfiles {
		t.Fatalf("promote: %+v", c)
	}
	if c := by["delete_after"].Context; c.TargetProfile != "" || c.CurrentProfiles != "" {
		t.Fatalf("delete_after kept the profiles: %+v", c)
	}
	raw, _ := json.Marshal(by["promote"])
	if !bytes.Contains(raw, []byte(`"target_profile":`)) || !bytes.Contains(raw, []byte(`"current_profiles":`)) {
		t.Fatalf("the entry the wallet gets: %s", raw)
	}
}

// A single promote's begin carries both fields to the wallet through
// /pending, never in the push.
func TestVaultApprovalBeginProfileContext(t *testing.T) {
	g := newDeregRig(t)
	a := testVaultIdentity(t, 1)
	const app = "304e0fe62f80473aa8c768916de8db65"
	tok, err := g.issuer.IssueAccessTokenAsserted("admin", "privasys-platform", "", nil, nil, tokens.Asserted{}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(map[string]any{
		"operation": "promote", "binding_version": 2,
		"handle": "apps.privasys.org/" + app + "/storage-kek/v3", "target": strings.Repeat("ab", 32),
		"members": []string{a.MemberID}, "member_identities": []vaultbinding.VaultIdentity{a},
		"context": map[string]string{"app_id": app, "target_profile": testTargetProfile, "current_profiles": testCurrentProfiles},
	})
	r := httptest.NewRequest("POST", "/fido2/vault-approval/begin", bytes.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	g.h.VaultApprovalBegin(g.issuer, "privasys-platform")(rec, r)
	if rec.Code != http.StatusOK {
		t.Fatalf("begin: %d %s", rec.Code, rec.Body.String())
	}
	var out struct {
		VaultOp string `json:"vault_op"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || out.VaultOp == "" {
		t.Fatalf("begin answer: %s", rec.Body.String())
	}
	pend := httptest.NewRecorder()
	g.h.VaultApprovalPending(g.issuer)(pend, httptest.NewRequest("GET", "/fido2/vault-approval/pending?challenge="+out.VaultOp, nil))
	if pend.Code != http.StatusOK {
		t.Fatalf("pending: %d %s", pend.Code, pend.Body.String())
	}
	var p map[string]any
	if err := json.Unmarshal(pend.Body.Bytes(), &p); err != nil {
		t.Fatal(err)
	}
	found := 0
	var walk func(v any)
	walk = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			if x["target_profile"] == testTargetProfile && x["current_profiles"] == testCurrentProfiles {
				found++
			}
			for _, c := range x {
				walk(c)
			}
		case []any:
			for _, c := range x {
				walk(c)
			}
		}
	}
	walk(p)
	if found != 1 {
		t.Fatalf("the profiles as sent, %d times in pending: %s", found, pend.Body.String())
	}
}
