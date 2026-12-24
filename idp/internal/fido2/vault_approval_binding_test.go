// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

package fido2

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"strconv"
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
func TestBindVaultOpMatchesTheVault(t *testing.T) {
	raw, err := os.ReadFile("../vaultbinding/testdata/binding_vectors.json")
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
	f := vaultOpFields{
		Operation: v.Binding.Op, Handle: v.Binding.Handle, Target: v.Binding.Target,
		PolicyVersion: v.Binding.PolicyVersion, Members: []string{v.Binding.Members[1], v.Binding.Members[0]},
		NewPolicy: json.RawMessage(v.Policy.PolicyAsSent),
	}
	target, err := checkVaultOpFields(f, false)
	if err != nil {
		t.Fatal(err)
	}
	fields, _, vaultOp, err := bindVaultOp(sub, f, target, v.Binding.Nonce, v.Binding.Exp)
	if err != nil {
		t.Fatal(err)
	}
	if vaultOp != v.Binding.VaultOp {
		t.Fatalf("vault_op %s, want %s", vaultOp, v.Binding.VaultOp)
	}
	// The fields returned rebuild the same text.
	back := vaultbinding.Binding{Members: fields.Members, Op: vaultbinding.BindingOp(fields.Op), Handle: fields.Handle,
		Target: fields.Target, PolicyVersion: fields.PolicyVersion, Approver: fields.Approver, Nonce: fields.Nonce, Exp: fields.Exp}
	if got, _ := back.VaultOp(); got != vaultOp {
		t.Fatalf("the returned fields rebuild %s, not %s", got, vaultOp)
	}
	if fields.HolderHead != "-" || fields.Approver != v.Binding.Approver {
		t.Fatalf("fields: %+v", fields)
	}
}

func TestCheckVaultOpFields(t *testing.T) {
	hex := strings.Repeat("ab", 32)
	policy := json.RawMessage(`{"a":1}`)
	pd, _ := vaultbinding.PolicyDigestJSON(policy)
	base := vaultOpFields{Handle: "vaults/x/k", Members: []string{memberA, memberB}}
	with := func(edit func(*vaultOpFields)) vaultOpFields { f := base; edit(&f); return f }

	ok := []struct {
		name    string
		f       vaultOpFields
		inBatch bool
		target  string
	}{
		{"promote", with(func(f *vaultOpFields) { f.Operation, f.Target = "promote", hex }), false, hex},
		{"export, dash", with(func(f *vaultOpFields) { f.Operation, f.Target = "export", "-" }), false, ""},
		{"delete", with(func(f *vaultOpFields) { f.Operation = "delete" }), false, ""},
		{"update_policy", with(func(f *vaultOpFields) { f.Operation, f.Target, f.NewPolicy = "update_policy", pd, policy }), false, pd},
		{"create", with(func(f *vaultOpFields) { f.Operation, f.Target, f.NewPolicy = "create", pd, policy }), false, pd},
		{"delete_after in a batch", with(func(f *vaultOpFields) { f.Operation, f.Target, f.TTLSeconds = "delete_after", hex, 7200 }), true, hex},
	}
	for _, c := range ok {
		if got, err := checkVaultOpFields(c.f, c.inBatch); err != nil || got != c.target {
			t.Errorf("%s: target %q, err %v", c.name, got, err)
		}
	}

	bad := []struct {
		name    string
		f       vaultOpFields
		inBatch bool
	}{
		{"no handle", with(func(f *vaultOpFields) { f.Operation, f.Target, f.Handle = "promote", hex, "" }), false},
		{"no members", with(func(f *vaultOpFields) { f.Operation, f.Target, f.Members = "promote", hex, nil }), false},
		{"promote without a target", with(func(f *vaultOpFields) { f.Operation = "promote" }), false},
		{"export with a target", with(func(f *vaultOpFields) { f.Operation, f.Target = "export", hex }), false},
		{"delete with a target", with(func(f *vaultOpFields) { f.Operation, f.Target = "delete", hex }), false},
		{"update without a policy", with(func(f *vaultOpFields) { f.Operation, f.Target = "update_policy", pd }), false},
		{"update bound to another policy", with(func(f *vaultOpFields) { f.Operation, f.Target, f.NewPolicy = "update_policy", hex, policy }), false},
		{"a policy on a promote", with(func(f *vaultOpFields) { f.Operation, f.Target, f.NewPolicy = "promote", hex, policy }), false},
		{"a policy the vault would refuse", with(func(f *vaultOpFields) {
			f.Operation, f.Target, f.NewPolicy = "update_policy", pd, json.RawMessage(`{"a":1.5}`)
		}), false},
		{"delete_after outside a batch", with(func(f *vaultOpFields) { f.Operation, f.Target = "delete_after", hex }), false},
		{"delete_after beyond a day", with(func(f *vaultOpFields) { f.Operation, f.Target, f.TTLSeconds = "delete_after", hex, 86401 }), true},
		{"a ttl on a promote", with(func(f *vaultOpFields) { f.Operation, f.Target, f.TTLSeconds = "promote", hex, 60 }), true},
		{"a v1 operation name", with(func(f *vaultOpFields) { f.Operation = "policy-update" }), false},
		{"create without its policy", with(func(f *vaultOpFields) { f.Operation, f.Target = "create", hex }), false},
		{"create at a version", with(func(f *vaultOpFields) {
			f.Operation, f.Target, f.NewPolicy, f.PolicyVersion = "create", pd, policy, 1
		}), false},
		{"create in a batch", with(func(f *vaultOpFields) { f.Operation, f.Target, f.NewPolicy = "create", pd, policy }), true},
	}
	for _, c := range bad {
		if _, err := checkVaultOpFields(c.f, c.inBatch); err == nil {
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
func TestCheckVaultDeleteAfterCreatedSuccessor(t *testing.T) {
	want, err := vaultbinding.DeleteAfterTarget("apps/x/data-v8", "")
	if err != nil {
		t.Fatal(err)
	}
	base := vaultOpFields{Operation: "delete_after", Handle: "apps/x/data-v7", Members: []string{memberA}, SuccessorHandle: "apps/x/data-v8"}
	for _, inBatch := range []bool{false, true} {
		if got, err := checkVaultOpFields(base, inBatch); err != nil || got != want {
			t.Errorf("inBatch=%v: target %q, err %v", inBatch, got, err)
		}
	}
	given := base
	given.Target = want
	if got, err := checkVaultOpFields(given, false); err != nil || got != want {
		t.Errorf("with the target stated: %q, %v", got, err)
	}
	bad := map[string]func(*vaultOpFields){
		"its own successor":            func(f *vaultOpFields) { f.SuccessorHandle = f.Handle },
		"a target for another":         func(f *vaultOpFields) { f.Target = strings.Repeat("ab", 32) },
		"a successor with a line":      func(f *vaultOpFields) { f.SuccessorHandle = "a\nb" },
		"held past the ordinary limit": func(f *vaultOpFields) { f.TTLSeconds = 601 },
	}
	for name, edit := range bad {
		f := base
		edit(&f)
		if _, err := checkVaultOpFields(f, false); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// update_policy_from binds the policy it replaces: the target is computed here
// from the two policies, as the vault's vector has it.
func TestCheckVaultUpdatePolicyFrom(t *testing.T) {
	raw, err := os.ReadFile("../vaultbinding/testdata/binding_vectors.json")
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
	f := vaultOpFields{
		Operation: "update_policy_from", Handle: v.With.Handle, PolicyVersion: v.With.PolicyVersion, Members: v.With.Members,
		NewPolicy: json.RawMessage(v.Policy.PolicyAsSent), CurrentPolicy: json.RawMessage(v.From.Current),
	}
	target, err := checkVaultOpFields(f, false)
	if err != nil || target != v.From.Target {
		t.Fatalf("target %q (%v), want %q", target, err, v.From.Target)
	}
	sub := strings.TrimPrefix(v.With.Approver, "oidc:0:")
	if _, _, vaultOp, err := bindVaultOp(sub, f, target, v.With.Nonce, v.With.Exp); err != nil || vaultOp != v.From.VaultOp {
		t.Fatalf("vault_op %q (%v), want %q", vaultOp, err, v.From.VaultOp)
	}
	bad := map[string]func(*vaultOpFields){
		"no current policy":       func(f *vaultOpFields) { f.CurrentPolicy = nil },
		"no new policy":           func(f *vaultOpFields) { f.NewPolicy = nil },
		"a target for other ones": func(f *vaultOpFields) { f.Target = strings.Repeat("ab", 32) },
	}
	for name, edit := range bad {
		g := f
		edit(&g)
		if _, err := checkVaultOpFields(g, false); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := checkVaultOpFields(f, true); err == nil {
		t.Error("in a batch: accepted")
	}
	plain := f
	plain.Operation = "update_policy"
	if _, err := checkVaultOpFields(plain, false); err == nil {
		t.Error("a current policy on a plain update_policy: accepted")
	}
}

// An app's own approval (wire formats §16): no vaults named, for app_policy
// only (app_recovery waits for its target), and never an empty member set for
// a vault's operation (§16.4, condition 1).
func TestCheckVaultAppPolicy(t *testing.T) {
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
	base := vaultOpFields{Operation: "app_policy", Handle: "app:" + a.AppID + ":policy", Target: a.Target, PolicyVersion: a.Seq, Document: &doc}
	with := func(edit func(*vaultOpFields)) vaultOpFields { f := base; edit(&f); return f }

	for name, f := range map[string]vaultOpFields{"with its document": base} {
		if got, err := checkVaultOpFields(f, false); err != nil || got != a.Target {
			t.Errorf("%s: target %q, err %v", name, got, err)
		}
	}
	// The text privasys.id builds is Vaults' vector.
	_, _, op, err := bindVaultOp("test-subject-1", base, a.Target, a.Nonce, a.Exp)
	if err != nil || op != a.VaultOp {
		t.Fatalf("vault_op %q, err %v; want %q", op, err, a.VaultOp)
	}

	other := `{"v":1,"app_id":"` + a.AppID + `","seq":32}`
	otherApp := strings.Replace(doc, a.AppID, "fedcba9876543210fedcba9876543210", 1)
	for name, c := range map[string]struct {
		f       vaultOpFields
		inBatch bool
	}{
		"with members":                           {with(func(f *vaultOpFields) { f.Members = []string{memberA} }), false},
		"without its document":                   {with(func(f *vaultOpFields) { f.Document = nil }), false},
		"a handle that is not a policy":          {with(func(f *vaultOpFields) { f.Handle = "vaults/x/k" }), false},
		"no target":                              {with(func(f *vaultOpFields) { f.Target = "" }), false},
		"another document":                       {with(func(f *vaultOpFields) { f.Document = &other }), false},
		"another app's document":                 {with(func(f *vaultOpFields) { f.Document = &otherApp }), false},
		"a document on a vault op":               {vaultOpFields{Operation: "delete", Handle: "vaults/x/k", Members: []string{memberA}, Document: &doc}, false},
		"app_recovery, a recovery id not a UUID": {vaultOpFields{Operation: "app_recovery", Handle: "app:" + a.AppID + ":recover:r1", Target: a.Target}, false},
		"a vault op with no members":             {vaultOpFields{Operation: "promote", Handle: "vaults/x/k", Target: a.Target}, false},
	} {
		if _, err := checkVaultOpFields(c.f, c.inBatch); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// A Drive tenant recovery on the current text (wire formats §16.1), against
// Vaults' vector: the target binds what is granted, and the reason enters it.
func TestCheckVaultAppRecovery(t *testing.T) {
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
	base := vaultOpFields{Operation: "app_recovery", Handle: "app:" + r.AppID + ":recover:" + r.RecoveryID, Target: r.Target, Recovery: &rec}
	with := func(edit func(*vaultOpFields)) vaultOpFields { f := base; edit(&f); return f }
	for name, f := range map[string]vaultOpFields{"with what it grants": base} {
		if got, err := checkVaultOpFields(f, false); err != nil || got != r.Target {
			t.Errorf("%s: target %q, err %v", name, got, err)
		}
	}
	_, _, op, err := bindVaultOp("test-subject-1", base, r.Target, r.Nonce, r.Exp)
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
		f       vaultOpFields
		inBatch bool
	}{
		"with members":              {with(func(f *vaultOpFields) { f.Members = []string{memberA} }), false},
		"in a batch":                {base, true},
		"without what it grants":    {with(func(f *vaultOpFields) { f.Recovery = nil }), false},
		"a recovery id not a UUID":  {with(func(f *vaultOpFields) { f.Handle = "app:" + r.AppID + ":recover:r1" }), false},
		"a policy version":          {with(func(f *vaultOpFields) { f.PolicyVersion = 1 }), false},
		"a longer grant":            {with(func(f *vaultOpFields) { f.Recovery = &longer }), false},
		"another recovery's fields": {with(func(f *vaultOpFields) { f.Recovery = &other }), false},
		"a reason over two lines":   {with(func(f *vaultOpFields) { f.Recovery = &broken }), false},
		"recovery on a policy":      {vaultOpFields{Operation: "app_policy", Handle: "app:" + r.AppID + ":policy", Target: r.Target, Recovery: &rec}, false},
	} {
		if _, err := checkVaultOpFields(c.f, c.inBatch); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// A batch of app policies (wire formats §16.6): each entry its own text with no
// vaults and its own document, of any app; never beside a vault operation, never
// a recovery, and bounded in size.
func TestVaultBatchAppPolicies(t *testing.T) {
	doc := func(app string, seq uint64) (string, string) {
		d := `{"v":1,"app_id":"` + app + `","seq":` + strconv.FormatUint(seq, 10) + `}`
		sum := sha256.Sum256([]byte(d))
		return d, hex.EncodeToString(sum[:])
	}
	entry := func(app string, seq uint64) vaultBatchEntry {
		d, target := doc(app, seq)
		return vaultBatchEntry{Operation: "app_policy", Handle: "app:" + app + ":policy", Target: target, PolicyVersion: seq, Document: &d}
	}
	a, b := strings.Repeat("a", 32), strings.Repeat("b", 32)
	got, err := validateVaultBatchEntries("Roll", []vaultBatchEntry{entry(b, 3), entry(a, 7)}, nil)
	if err != nil || len(got) != 2 || got[0].Handle != "app:"+a+":policy" {
		t.Fatalf("two apps' policies: %v %+v", err, got)
	}
	n := 0
	nonce := func() (string, error) { n++; return strings.Repeat("A", 21) + string(rune('A'+n)), nil }
	if _, _, err := bindVaultBatch("owner", "Roll", 1_000, 1_100, got, nonce); err != nil {
		t.Fatalf("bind: %v", err)
	}
	for _, e := range got {
		if e.Binding == nil || len(e.Binding.Members) != 0 || e.VaultOp == "" {
			t.Fatalf("entry %s: %+v", e.Handle, e.Binding)
		}
	}

	promote := vaultBatchEntry{Operation: "promote", Handle: "vaults/x/k", Target: strings.Repeat("ab", 32), Members: []string{memberA}}
	noDoc := entry(a, 7)
	noDoc.Document = nil
	recovery := vaultBatchEntry{Operation: "app_recovery", Handle: "app:" + a + ":recover:3f2a6c1e-8b4d-4e2a-9c1f-0a1b2c3d4e5f", Target: strings.Repeat("ab", 32)}
	big := strings.Repeat("x", 60<<10)
	heavy := make([]vaultBatchEntry, 0, 20)
	for i := 0; i < 20; i++ {
		app := strings.Repeat(strconv.Itoa(i%10), 31) + string(rune('a'+i))
		d := `{"v":1,"app_id":"` + app + `","seq":1,"pad":"` + big + `"}`
		sum := sha256.Sum256([]byte(d))
		heavy = append(heavy, vaultBatchEntry{Operation: "app_policy", Handle: "app:" + app + ":policy", Target: hex.EncodeToString(sum[:]), PolicyVersion: 1, Document: &d})
	}
	for name, c := range map[string]struct {
		entries []vaultBatchEntry
		ids     []vaultbinding.VaultIdentity
	}{
		"beside a vault operation": {[]vaultBatchEntry{entry(a, 7), promote}, nil},
		"without its document":     {[]vaultBatchEntry{noDoc}, nil},
		"a recovery":               {[]vaultBatchEntry{recovery}, nil},
		"with vault identities":    {[]vaultBatchEntry{entry(a, 7)}, []vaultbinding.VaultIdentity{{MemberID: memberA}}},
		"the same app twice":       {[]vaultBatchEntry{entry(a, 7), entry(a, 7)}, nil},
		"over a MiB of documents":  {heavy, nil},
	} {
		_, err := validateVaultBatchEntries("Roll", c.entries, c.ids)
		if err == nil {
			t.Errorf("%s: accepted", name)
		} else if name == "over a MiB of documents" && !strings.Contains(err.Error(), "together") {
			t.Errorf("%s: refused for another reason: %v", name, err)
		}
	}
}

// An app approval's binding says "members": [], never null, in a single answer
// and in each entry of a batch: the wallet refuses a binding without a list.
func TestAppBindingMembersIsAnEmptyList(t *testing.T) {
	doc := `{"v":1,"app_id":"` + strings.Repeat("a", 32) + `","seq":1}`
	sum := sha256.Sum256([]byte(doc))
	f := vaultOpFields{Operation: "app_policy", Handle: "app:" + strings.Repeat("a", 32) + ":policy", Target: hex.EncodeToString(sum[:]), PolicyVersion: 1, Document: &doc}
	fields, _, _, err := bindVaultOp("owner", f, f.Target, strings.Repeat("A", 22), 1_000)
	if err != nil {
		t.Fatal(err)
	}
	out, _ := json.Marshal(fields)
	if !strings.Contains(string(out), `"members":[]`) {
		t.Fatalf("single: %s", out)
	}
	entries, err := validateVaultBatchEntries("Roll", []vaultBatchEntry{{Operation: "app_policy", Handle: f.Handle, Target: f.Target, PolicyVersion: 1, Document: &doc}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := bindVaultBatch("owner", "Roll", 900, 1_000, entries, func() (string, error) { return strings.Repeat("B", 22), nil }); err != nil {
		t.Fatal(err)
	}
	out, _ = json.Marshal(entries[0])
	if !strings.Contains(string(out), `"members":[]`) {
		t.Fatalf("batch entry: %s", out)
	}
}
