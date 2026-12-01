// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

package fido2

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/Privasys/idp/internal/vaultbinding"
)

const (
	memberA = "1111111111111111111111111111111111111111111111111111111111111111"
	memberB = "2222222222222222222222222222222222222222222222222222222222222222"
)

// The vault's own vector: an update_policy bound to the digest of the policy
// as sent. What this builds must be that text's digest, field for field.
func TestBindVaultV2MatchesTheVault(t *testing.T) {
	raw, err := os.ReadFile("../vaultbinding/testdata/v2_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Binding struct {
			Approver, Handle, Nonce, Op, Target string
			Exp                                 int64
			Members                             []string
			PolicyVersion                       uint64 `json:"policy_version"`
			VaultOp                             string `json:"vault_op"`
		} `json:"binding_v2_update_policy_with_pd"`
		Policy struct {
			PolicyAsSent string `json:"policy_as_sent"`
		} `json:"policy_digest"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	sub := strings.TrimPrefix(v.Binding.Approver, "oidc:0:")
	f := vaultV2Fields{
		Operation: v.Binding.Op, Handle: v.Binding.Handle, Target: v.Binding.Target,
		PolicyVersion: v.Binding.PolicyVersion, Members: []string{v.Binding.Members[1], v.Binding.Members[0]},
		NewPolicy: json.RawMessage(v.Policy.PolicyAsSent),
	}
	target, err := checkVaultV2Fields(f, false)
	if err != nil {
		t.Fatal(err)
	}
	fields, _, vaultOp, err := bindVaultV2(sub, f, target, v.Binding.Nonce, v.Binding.Exp)
	if err != nil {
		t.Fatal(err)
	}
	if vaultOp != v.Binding.VaultOp {
		t.Fatalf("vault_op %s, want %s", vaultOp, v.Binding.VaultOp)
	}
	// The fields returned rebuild the same text.
	back := vaultbinding.BindingV2{Members: fields.Members, Op: vaultbinding.BindingOp(fields.Op), Handle: fields.Handle,
		Target: fields.Target, PolicyVersion: fields.PolicyVersion, Approver: fields.Approver, Nonce: fields.Nonce, Exp: fields.Exp}
	if got, _ := back.VaultOp(); got != vaultOp {
		t.Fatalf("the returned fields rebuild %s, not %s", got, vaultOp)
	}
	if fields.HolderHead != "-" || fields.Approver != v.Binding.Approver {
		t.Fatalf("fields: %+v", fields)
	}
}

func TestCheckVaultV2Fields(t *testing.T) {
	hex := strings.Repeat("ab", 32)
	policy := json.RawMessage(`{"a":1}`)
	pd, _ := vaultbinding.PolicyDigestJSON(policy)
	base := vaultV2Fields{Handle: "vaults/x/k", Members: []string{memberA, memberB}}
	with := func(edit func(*vaultV2Fields)) vaultV2Fields { f := base; edit(&f); return f }

	ok := []struct {
		name    string
		f       vaultV2Fields
		inBatch bool
		target  string
	}{
		{"promote", with(func(f *vaultV2Fields) { f.Operation, f.Target = "promote", hex }), false, hex},
		{"export, dash", with(func(f *vaultV2Fields) { f.Operation, f.Target = "export", "-" }), false, ""},
		{"delete", with(func(f *vaultV2Fields) { f.Operation = "delete" }), false, ""},
		{"update_policy", with(func(f *vaultV2Fields) { f.Operation, f.Target, f.NewPolicy = "update_policy", pd, policy }), false, pd},
		{"create", with(func(f *vaultV2Fields) { f.Operation, f.Target, f.NewPolicy = "create", pd, policy }), false, pd},
		{"delete_after in a batch", with(func(f *vaultV2Fields) { f.Operation, f.Target, f.TTLSeconds = "delete_after", hex, 7200 }), true, hex},
	}
	for _, c := range ok {
		if got, err := checkVaultV2Fields(c.f, c.inBatch); err != nil || got != c.target {
			t.Errorf("%s: target %q, err %v", c.name, got, err)
		}
	}

	bad := []struct {
		name    string
		f       vaultV2Fields
		inBatch bool
	}{
		{"no handle", with(func(f *vaultV2Fields) { f.Operation, f.Target, f.Handle = "promote", hex, "" }), false},
		{"no members", with(func(f *vaultV2Fields) { f.Operation, f.Target, f.Members = "promote", hex, nil }), false},
		{"promote without a target", with(func(f *vaultV2Fields) { f.Operation = "promote" }), false},
		{"export with a target", with(func(f *vaultV2Fields) { f.Operation, f.Target = "export", hex }), false},
		{"delete with a target", with(func(f *vaultV2Fields) { f.Operation, f.Target = "delete", hex }), false},
		{"update without a policy", with(func(f *vaultV2Fields) { f.Operation, f.Target = "update_policy", pd }), false},
		{"update bound to another policy", with(func(f *vaultV2Fields) { f.Operation, f.Target, f.NewPolicy = "update_policy", hex, policy }), false},
		{"a policy on a promote", with(func(f *vaultV2Fields) { f.Operation, f.Target, f.NewPolicy = "promote", hex, policy }), false},
		{"a policy the vault would refuse", with(func(f *vaultV2Fields) {
			f.Operation, f.Target, f.NewPolicy = "update_policy", pd, json.RawMessage(`{"a":1.5}`)
		}), false},
		{"delete_after outside a batch", with(func(f *vaultV2Fields) { f.Operation, f.Target = "delete_after", hex }), false},
		{"delete_after beyond a day", with(func(f *vaultV2Fields) { f.Operation, f.Target, f.TTLSeconds = "delete_after", hex, 86401 }), true},
		{"a ttl on a promote", with(func(f *vaultV2Fields) { f.Operation, f.Target, f.TTLSeconds = "promote", hex, 60 }), true},
		{"a v1 operation name", with(func(f *vaultV2Fields) { f.Operation = "policy-update" }), false},
		{"create without its policy", with(func(f *vaultV2Fields) { f.Operation, f.Target = "create", hex }), false},
		{"create at a version", with(func(f *vaultV2Fields) {
			f.Operation, f.Target, f.NewPolicy, f.PolicyVersion = "create", pd, policy, 1
		}), false},
		{"create in a batch", with(func(f *vaultV2Fields) { f.Operation, f.Target, f.NewPolicy = "create", pd, policy }), true},
	}
	for _, c := range bad {
		if _, err := checkVaultV2Fields(c.f, c.inBatch); err == nil {
			t.Errorf("%s: accepted", c.name)
		}
	}
}

func TestCheckVaultMemberIdentitiesCoversTheMembers(t *testing.T) {
	if err := checkVaultMemberIdentities([]string{memberA}, nil); err == nil {
		t.Error("no identities: accepted")
	}
	// An identity that does not agree with itself is refused whoever it names.
	bogus := []vaultbinding.VaultIdentity{{MemberID: memberA, MemberPublicKey: "04", QuoteB64: "AA"}}
	if err := checkVaultMemberIdentities([]string{memberA}, bogus); err == nil {
		t.Error("an inconsistent identity: accepted")
	}
}

// A delete_after whose successor is created (a migration or a rotation) needs
// no promote beside it: it names the successor, and the target is computed.
func TestCheckVaultV2DeleteAfterCreatedSuccessor(t *testing.T) {
	want, err := vaultbinding.DeleteAfterTarget("apps/x/data-v8", "")
	if err != nil {
		t.Fatal(err)
	}
	base := vaultV2Fields{Operation: "delete_after", Handle: "apps/x/data-v7", Members: []string{memberA}, SuccessorHandle: "apps/x/data-v8"}
	for _, inBatch := range []bool{false, true} {
		if got, err := checkVaultV2Fields(base, inBatch); err != nil || got != want {
			t.Errorf("inBatch=%v: target %q, err %v", inBatch, got, err)
		}
	}
	given := base
	given.Target = want
	if got, err := checkVaultV2Fields(given, false); err != nil || got != want {
		t.Errorf("with the target stated: %q, %v", got, err)
	}
	bad := map[string]func(*vaultV2Fields){
		"its own successor":            func(f *vaultV2Fields) { f.SuccessorHandle = f.Handle },
		"a target for another":         func(f *vaultV2Fields) { f.Target = strings.Repeat("ab", 32) },
		"a successor with a line":      func(f *vaultV2Fields) { f.SuccessorHandle = "a\nb" },
		"held past the ordinary limit": func(f *vaultV2Fields) { f.TTLSeconds = 601 },
	}
	for name, edit := range bad {
		f := base
		edit(&f)
		if _, err := checkVaultV2Fields(f, false); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// update_policy_from binds the policy it replaces: the target is computed here
// from the two policies, as the vault's vector has it.
func TestCheckVaultV2UpdatePolicyFrom(t *testing.T) {
	raw, err := os.ReadFile("../vaultbinding/testdata/v2_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		From struct {
			Current string `json:"current_policy_as_get_policy_returns_it"`
			Target  string `json:"target"`
			VaultOp string `json:"vault_op"`
		} `json:"binding_v2_update_policy_from"`
		With struct {
			Approver, Handle, Nonce string
			Exp                     int64
			Members                 []string
			PolicyVersion           uint64 `json:"policy_version"`
		} `json:"binding_v2_update_policy_with_pd"`
		Policy struct {
			PolicyAsSent string `json:"policy_as_sent"`
		} `json:"policy_digest"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	f := vaultV2Fields{
		Operation: "update_policy_from", Handle: v.With.Handle, PolicyVersion: v.With.PolicyVersion, Members: v.With.Members,
		NewPolicy: json.RawMessage(v.Policy.PolicyAsSent), CurrentPolicy: json.RawMessage(v.From.Current),
	}
	target, err := checkVaultV2Fields(f, false)
	if err != nil || target != v.From.Target {
		t.Fatalf("target %q (%v), want %q", target, err, v.From.Target)
	}
	sub := strings.TrimPrefix(v.With.Approver, "oidc:0:")
	if _, _, vaultOp, err := bindVaultV2(sub, f, target, v.With.Nonce, v.With.Exp); err != nil || vaultOp != v.From.VaultOp {
		t.Fatalf("vault_op %q (%v), want %q", vaultOp, err, v.From.VaultOp)
	}
	bad := map[string]func(*vaultV2Fields){
		"no current policy":       func(f *vaultV2Fields) { f.CurrentPolicy = nil },
		"no new policy":           func(f *vaultV2Fields) { f.NewPolicy = nil },
		"a target for other ones": func(f *vaultV2Fields) { f.Target = strings.Repeat("ab", 32) },
	}
	for name, edit := range bad {
		g := f
		edit(&g)
		if _, err := checkVaultV2Fields(g, false); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := checkVaultV2Fields(f, true); err == nil {
		t.Error("in a batch: accepted")
	}
	plain := f
	plain.Operation = "update_policy"
	if _, err := checkVaultV2Fields(plain, false); err == nil {
		t.Error("a current policy on a plain update_policy: accepted")
	}
}

// An app's own approval (wire formats §16): no vaults named, for app_policy
// only (app_recovery waits for its target), and never an empty member set for
// a vault's operation (§16.4, condition 1).
func TestCheckVaultV2AppPolicy(t *testing.T) {
	raw, err := os.ReadFile("../vaultbinding/testdata/app_approval_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		AppPolicy struct {
			AppID    string `json:"app_id"`
			Approver string `json:"approver"`
			Document string `json:"document"`
			Exp      int64  `json:"exp"`
			Nonce    string `json:"nonce"`
			Seq      uint64 `json:"seq"`
			Target   string `json:"target"`
			VaultOp  string `json:"vault_op"`
		} `json:"app_policy"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	a := v.AppPolicy
	doc := a.Document
	base := vaultV2Fields{Operation: "app_policy", Handle: "app:" + a.AppID + ":policy", Target: a.Target, PolicyVersion: a.Seq, Document: &doc}
	with := func(edit func(*vaultV2Fields)) vaultV2Fields { f := base; edit(&f); return f }

	for name, f := range map[string]vaultV2Fields{"with its document": base} {
		if got, err := checkVaultV2Fields(f, false); err != nil || got != a.Target {
			t.Errorf("%s: target %q, err %v", name, got, err)
		}
	}
	// The text privasys.id builds is Vaults' vector.
	_, _, op, err := bindVaultV2("test-subject-1", base, a.Target, a.Nonce, a.Exp)
	if err != nil || op != a.VaultOp {
		t.Fatalf("vault_op %q, err %v; want %q", op, err, a.VaultOp)
	}

	other := `{"v":1,"app_id":"` + a.AppID + `","seq":32}`
	otherApp := strings.Replace(doc, a.AppID, "fedcba9876543210fedcba9876543210", 1)
	for name, c := range map[string]struct {
		f       vaultV2Fields
		inBatch bool
	}{
		"with members":                  {with(func(f *vaultV2Fields) { f.Members = []string{memberA} }), false},
		"without its document":          {with(func(f *vaultV2Fields) { f.Document = nil }), false},
		"in a batch":                    {base, true},
		"a handle that is not a policy": {with(func(f *vaultV2Fields) { f.Handle = "vaults/x/k" }), false},
		"no target":                     {with(func(f *vaultV2Fields) { f.Target = "" }), false},
		"another document":              {with(func(f *vaultV2Fields) { f.Document = &other }), false},
		"another app's document":        {with(func(f *vaultV2Fields) { f.Document = &otherApp }), false},
		"a document on a vault op":      {vaultV2Fields{Operation: "delete", Handle: "vaults/x/k", Members: []string{memberA}, Document: &doc}, false},
		"app_recovery, a recovery id not a UUID": {vaultV2Fields{Operation: "app_recovery", Handle: "app:" + a.AppID + ":recover:r1", Target: a.Target}, false},
		"a vault op with no members":    {vaultV2Fields{Operation: "promote", Handle: "vaults/x/k", Target: a.Target}, false},
	} {
		if _, err := checkVaultV2Fields(c.f, c.inBatch); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// A Drive tenant recovery on the current text (wire formats §16.1), against
// Vaults' vector: the target binds what is granted, and the reason enters it.
func TestCheckVaultV2AppRecovery(t *testing.T) {
	raw, err := os.ReadFile("../vaultbinding/testdata/app_approval_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		R struct {
			AppID      string `json:"app_id"`
			Approver   string `json:"approver"`
			Exp        int64  `json:"exp"`
			GranteeSub string `json:"grantee_sub"`
			Nonce      string `json:"nonce"`
			Reason     string `json:"reason"`
			RecoveryID string `json:"recovery_id"`
			Target     string `json:"target"`
			TenantID   string `json:"tenant_id"`
			TTLSeconds int64  `json:"ttl_seconds"`
			VaultOp    string `json:"vault_op"`
			Refused    []struct {
				VaultOp string `json:"vault_op"`
			} `json:"refused"`
		} `json:"app_recovery"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	r := v.R
	rec := appRecovery{RecoveryID: r.RecoveryID, TenantID: r.TenantID, GranteeSub: r.GranteeSub, TTLSeconds: r.TTLSeconds, Reason: r.Reason}
	if got, err := rec.Target(); err != nil || got != r.Target {
		t.Fatalf("target %q, err %v; want %q", got, err, r.Target)
	}
	base := vaultV2Fields{Operation: "app_recovery", Handle: "app:" + r.AppID + ":recover:" + r.RecoveryID, Target: r.Target, Recovery: &rec}
	with := func(edit func(*vaultV2Fields)) vaultV2Fields { f := base; edit(&f); return f }
	for name, f := range map[string]vaultV2Fields{"with what it grants": base} {
		if got, err := checkVaultV2Fields(f, false); err != nil || got != r.Target {
			t.Errorf("%s: target %q, err %v", name, got, err)
		}
	}
	_, _, op, err := bindVaultV2("test-subject-1", base, r.Target, r.Nonce, r.Exp)
	if err != nil || op != r.VaultOp {
		t.Fatalf("vault_op %q, err %v; want %q", op, err, r.VaultOp)
	}
	for _, x := range r.Refused {
		if x.VaultOp == op {
			t.Fatal("a refused recovery has the same vault_op")
		}
	}

	longer, other := rec, rec
	longer.TTLSeconds = 86400
	other.RecoveryID = "00000000-0000-4000-8000-000000000000"
	broken := rec
	broken.Reason = "two\nlines"
	for name, c := range map[string]struct {
		f       vaultV2Fields
		inBatch bool
	}{
		"with members":              {with(func(f *vaultV2Fields) { f.Members = []string{memberA} }), false},
		"in a batch":                {base, true},
		"without what it grants":    {with(func(f *vaultV2Fields) { f.Recovery = nil }), false},
		"a recovery id not a UUID":  {with(func(f *vaultV2Fields) { f.Handle = "app:" + r.AppID + ":recover:r1" }), false},
		"a policy version":          {with(func(f *vaultV2Fields) { f.PolicyVersion = 1 }), false},
		"a longer grant":            {with(func(f *vaultV2Fields) { f.Recovery = &longer }), false},
		"another recovery's fields": {with(func(f *vaultV2Fields) { f.Recovery = &other }), false},
		"a reason over two lines":   {with(func(f *vaultV2Fields) { f.Recovery = &broken }), false},
		"recovery on a policy":      {vaultV2Fields{Operation: "app_policy", Handle: "app:" + r.AppID + ":policy", Target: r.Target, Recovery: &rec}, false},
	} {
		if _, err := checkVaultV2Fields(c.f, c.inBatch); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
