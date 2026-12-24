// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

package fido2

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Privasys/idp/internal/vaultbinding"
)

// testVaultIdentity builds an identity that agrees with itself: a v3 SGX
// quote whose report data commits to the member id and billing id.
func testVaultIdentity(t *testing.T, seed byte) vaultbinding.VaultIdentity {
	t.Helper()
	pub := append([]byte{0x04}, make([]byte, 64)...)
	for i := 1; i < len(pub); i++ {
		pub[i] = seed
	}
	id, err := vaultbinding.MemberID(pub)
	if err != nil {
		t.Fatal(err)
	}
	billing := strings.Repeat("b", 64)
	mrenclave := strings.Repeat("47", 32)
	quote := make([]byte, 48+384+16)
	binary.LittleEndian.PutUint16(quote[0:2], 3)
	mr, _ := hex.DecodeString(mrenclave)
	copy(quote[48+64:], mr)
	rd := vaultbinding.IdentityReportData(id, billing)
	copy(quote[48+320:], rd[:])
	out := vaultbinding.VaultIdentity{
		MemberID: id, MemberPublicKey: hex.EncodeToString(pub), BillingID: billing,
		MRENCLAVE: mrenclave, QuoteB64: base64.RawURLEncoding.EncodeToString(quote),
	}
	if err := out.CheckConsistent(); err != nil {
		t.Fatalf("test identity: %v", err)
	}
	return out
}

func testNonce() func() (string, error) {
	n := byte(0)
	return func() (string, error) {
		n++
		b := make([]byte, 16)
		b[0] = n
		return base64.RawURLEncoding.EncodeToString(b), nil
	}
}

func TestVaultBatchMigrateInOneTap(t *testing.T) {
	a, b := testVaultIdentity(t, 1), testVaultIdentity(t, 2)
	ids := []vaultbinding.VaultIdentity{a, b}
	members := []string{a.MemberID, b.MemberID}
	profile := strings.Repeat("ab", 32)
	after, err := vaultbinding.DeleteAfterTarget("apps/x/data-v2", profile)
	if err != nil {
		t.Fatal(err)
	}
	in := []vaultBatchEntry{
		{Operation: "promote", Handle: "apps/x/data-v2", Target: profile, PolicyVersion: 1, Members: members},
		{Operation: "delete_after", Handle: "apps/x/data-v1", Target: after, PolicyVersion: 7, Members: members, TTLSeconds: 7200},
	}
	entries, err := validateVaultBatchEntries("Upgrade x", in, ids)
	if err != nil {
		t.Fatal(err)
	}
	const now, exp = int64(1_800_000_000), int64(1_800_000_300)
	batchID, sum, err := bindVaultBatch("user-1", "Upgrade x", now, exp, entries, testNonce())
	if err != nil {
		t.Fatal(err)
	}
	if batchID != base64.RawURLEncoding.EncodeToString(sum[:]) {
		t.Fatal("batch id is not the batch binding")
	}

	var promote, del *vaultBatchEntry
	for i := range entries {
		switch entries[i].Operation {
		case "promote":
			promote = &entries[i]
		case "delete_after":
			del = &entries[i]
		}
	}
	// The promote expires with the batch; the delete outlives it by its ttl.
	if promote.Binding.Exp != exp || promote.tokenExp(exp) != exp {
		t.Errorf("promote exp %d", promote.Binding.Exp)
	}
	if del.Binding.Exp != now+7200 || del.tokenExp(exp) != now+7200 {
		t.Errorf("delete_after exp %d, want %d", del.Binding.Exp, now+7200)
	}
	// Each entry's vault_op is its binding's digest, rebuilt from the fields returned.
	for _, e := range entries {
		back := vaultbinding.Binding{Members: e.Binding.Members, Op: vaultbinding.BindingOp(e.Binding.Op),
			Handle: e.Binding.Handle, Target: e.Binding.Target, PolicyVersion: e.Binding.PolicyVersion,
			Approver: e.Binding.Approver, Nonce: e.Binding.Nonce, Exp: e.Binding.Exp}
		if got, _ := back.VaultOp(); got != e.VaultOp {
			t.Errorf("%s: fields rebuild %s, not %s", e.Operation, got, e.VaultOp)
		}
		if e.Binding.Approver != "oidc:0:user-1" {
			t.Errorf("approver %q", e.Binding.Approver)
		}
	}
	// The batch id is the batch text (privasys-vault-approval-batch-v1) over the vault_ops, with the batch's expiry.
	want := sha256.Sum256([]byte("privasys-vault-approval-batch-v1\nUpgrade x\n1800000300\n2\n" +
		entries[0].Operation + " " + entries[0].VaultOp + "\n" + entries[1].Operation + " " + entries[1].VaultOp))
	if sum != want {
		t.Error("batch binding is not the v1 batch text over the entries")
	}
}

func TestVaultBatchDeleteAfterDefaultsToAnHour(t *testing.T) {
	a := testVaultIdentity(t, 1)
	profile := strings.Repeat("ab", 32)
	after, _ := vaultbinding.DeleteAfterTarget("k2", profile)
	entries, err := validateVaultBatchEntries("L", []vaultBatchEntry{
		{Operation: "promote", Handle: "k2", Target: profile, Members: []string{a.MemberID}},
		{Operation: "delete_after", Handle: "k1", Target: after, Members: []string{a.MemberID}},
	}, []vaultbinding.VaultIdentity{a})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := bindVaultBatch("u", "L", 1000, 1300, entries, testNonce()); err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.Operation == "delete_after" && e.Binding.Exp != 1000+3600 {
			t.Errorf("delete_after exp %d, want %d", e.Binding.Exp, 1000+3600)
		}
	}
}

func TestVaultBatchRefusals(t *testing.T) {
	a, b := testVaultIdentity(t, 1), testVaultIdentity(t, 2)
	ids := []vaultbinding.VaultIdentity{a}
	m := []string{a.MemberID}
	hex64 := strings.Repeat("ab", 32)
	after, _ := vaultbinding.DeleteAfterTarget("k2", hex64)
	policy := json.RawMessage(`{"a":1}`)
	pd, _ := vaultbinding.PolicyDigestJSON(policy)
	promote := vaultBatchEntry{Operation: "promote", Handle: "k2", Target: hex64, Members: m}

	if _, err := validateVaultBatchEntries("L", []vaultBatchEntry{promote,
		{Operation: "update_policy", Handle: "k3", Target: pd, NewPolicy: policy, Members: m}}, ids); err != nil {
		t.Errorf("promote with a policy update: %v", err)
	}

	bad := map[string][]vaultBatchEntry{
		"a delete_after with no promote of its successor": {{Operation: "delete_after", Handle: "k1", Target: after, Members: m}},
		"a delete_after for another successor": {promote,
			{Operation: "delete_after", Handle: "k1", Target: strings.Repeat("cd", 32), Members: m}},
		"an export":                        {{Operation: "export", Handle: "k1", Members: m}},
		"a plain delete":                   {{Operation: "delete", Handle: "k1", Members: m}},
		"an av_genesis":                    {{Operation: "av_genesis", Handle: "k1", Target: hex64, Members: m}},
		"a v1 app-policy":                  {{Operation: "app-policy", Handle: "app:x:policy", Target: hex64, Members: m}},
		"a member with no identity":        {{Operation: "promote", Handle: "k2", Target: hex64, Members: []string{a.MemberID, b.MemberID}}},
		"the same operation twice":         {promote, promote},
		"a ttl on a promote":               {{Operation: "promote", Handle: "k2", Target: hex64, Members: m, TTLSeconds: 60}},
		"a policy update bound to another": {{Operation: "update_policy", Handle: "k3", Target: hex64, NewPolicy: policy, Members: m}},
		"a handle with a space":            {{Operation: "promote", Handle: "k 2", Target: hex64, Members: m}},
	}
	for name, entries := range bad {
		if _, err := validateVaultBatchEntries("L", entries, ids); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := validateVaultBatchEntries(" L", []vaultBatchEntry{promote}, ids); err == nil {
		t.Error("a padded label: accepted")
	}
	if _, err := validateVaultBatchEntries("L", nil, ids); err == nil {
		t.Error("an empty batch: accepted")
	}
}

func TestVaultBatchDeleteAfterCreatedSuccessor(t *testing.T) {
	a := testVaultIdentity(t, 1)
	ids := []vaultbinding.VaultIdentity{a}
	m := []string{a.MemberID}
	entries, err := validateVaultBatchEntries("Rotate", []vaultBatchEntry{
		{Operation: "delete_after", Handle: "k/v7", SuccessorHandle: "k/v8", Members: m},
	}, ids)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := vaultbinding.DeleteAfterTarget("k/v8", "")
	if entries[0].Target != want {
		t.Fatalf("target %q, want %q", entries[0].Target, want)
	}
	if _, _, err := bindVaultBatch("u", "Rotate", 1000, 1300, entries, testNonce()); err != nil {
		t.Fatal(err)
	}
	// Its successor exists already, so it expires with the batch.
	if entries[0].Binding.Target != want || entries[0].Binding.Exp != 1300 {
		t.Fatalf("binding %+v", entries[0].Binding)
	}
	if _, err := validateVaultBatchEntries("L", []vaultBatchEntry{
		{Operation: "delete_after", Handle: "k/v7", SuccessorHandle: "k/v8", Members: m, TTLSeconds: 601},
	}, ids); err == nil {
		t.Error("a created-successor delete held past the ordinary limit: accepted")
	}
	if _, err := validateVaultBatchEntries("L", []vaultBatchEntry{
		{Operation: "promote", Handle: "k2", Target: strings.Repeat("ab", 32), Members: m, SuccessorHandle: "k3"},
	}, ids); err == nil {
		t.Error("a successor on a promote: accepted")
	}
}

// An old build is retired from every key of its app in one tap: the data
// key's policy narrowed (update_policy_from, bound to the policy it replaces)
// and a TEE profile retired from each other key (retire_tee), each entry
// expiring with the batch.
func TestVaultBatchRetireTee(t *testing.T) {
	a := testVaultIdentity(t, 1)
	ids := []vaultbinding.VaultIdentity{a}
	m := []string{a.MemberID}
	const app = "apps.privasys.org/304e0fe62f80473aa8c768916de8db65/"
	profile := strings.Repeat("b1", 32)
	retire := func(handle string) vaultBatchEntry {
		return vaultBatchEntry{Operation: "retire_tee", Handle: handle, Target: profile, PolicyVersion: 3, Members: m}
	}
	current := json.RawMessage(`{"a":1,"b":2}`)
	policy := json.RawMessage(`{"a":1}`)
	pd, _ := vaultbinding.PolicyDigestJSON(policy)
	cpd, _ := vaultbinding.PolicyDigestJSON(current)
	fromTarget, err := vaultbinding.UpdatePolicyFromTarget(cpd, pd)
	if err != nil {
		t.Fatal(err)
	}
	narrow := vaultBatchEntry{Operation: "update_policy_from", Handle: app + "data", Target: fromTarget,
		CurrentPolicy: current, NewPolicy: policy, PolicyVersion: 2, Members: m}
	plain := vaultBatchEntry{Operation: "update_policy", Handle: app + "data", Target: pd, NewPolicy: policy, PolicyVersion: 2, Members: m}
	batch := []vaultBatchEntry{narrow}
	for _, k := range []string{"f5/derive", "anchors/issuance-0", "anchors/issuance-1", "anchors/issuance-2"} {
		batch = append(batch, retire(app+k))
	}
	entries, err := validateVaultBatchEntries("Retire build", batch, ids)
	if err != nil {
		t.Fatalf("a retire batch: %v", err)
	}
	if _, _, err := bindVaultBatch("u", "Retire build", 1000, 1300, entries, testNonce()); err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.Binding == nil || e.Binding.Exp != 1300 {
			t.Fatalf("%s: binding %+v", e.Handle, e.Binding)
		}
		// The update is bound to the policy it replaces, which the wallet is
		// shown.
		if e.Operation == "update_policy_from" && (e.Binding.Target != fromTarget || string(e.CurrentPolicy) != string(current)) {
			t.Fatalf("update_policy_from: %+v", e)
		}
	}
	if _, err := validateVaultBatchEntries("L", []vaultBatchEntry{retire(app + "f5/derive")}, ids); err != nil {
		t.Errorf("retire_tee alone in a batch: %v", err)
	}

	hex64 := strings.Repeat("ab", 32)
	after, _ := vaultbinding.DeleteAfterTarget(app+"k2", hex64)
	mixed := map[string]vaultBatchEntry{
		"a promote":        {Operation: "promote", Handle: app + "k2", Target: hex64, Members: m},
		"a plain update":   plain,
		"a revoke_pending": {Operation: "revoke_pending", Handle: app + "k4", Target: hex64, Members: m},
		"a delete_after":   {Operation: "delete_after", Handle: app + "k1", Target: after, Members: m},
		"an app policy":    {Operation: "app_policy", Handle: "app:x:policy", Target: hex64},
	}
	for name, other := range mixed {
		if _, err := validateVaultBatchEntries("L", []vaultBatchEntry{retire(app + "f5/derive"), other}, ids); err == nil {
			t.Errorf("retire_tee beside %s: accepted", name)
		}
	}
	otherApp := narrow
	otherApp.Handle = "apps.privasys.org/00000000000000000000000000000000/data"
	notApp := narrow
	notApp.Handle = "k3"
	cross := map[string][]vaultBatchEntry{
		"another app's key":        {retire(app + "f5/derive"), otherApp},
		"a key of no app":          {retire(app + "f5/derive"), notApp},
		"a retire of no app":       {retire("k1")},
		"an empty app id":          {retire("apps.privasys.org//f5/derive")},
		"an app id with no key":    {retire("apps.privasys.org/304e0fe62f80473aa8c768916de8db65")},
		"another app's retire_tee": {retire(app + "f5/derive"), retire("apps.privasys.org/00000000000000000000000000000000/f5/derive")},
		"a retire held past it":    {func() vaultBatchEntry { e := retire(app + "f5/derive"); e.TTLSeconds = 3600; return e }()},
		"the same key twice":       {retire(app + "f5/derive"), retire(app + "f5/derive")},
		"a retire with no profile": {func() vaultBatchEntry { e := retire(app + "f5/derive"); e.Target = ""; return e }()},
	}
	for name, entries := range cross {
		if _, err := validateVaultBatchEntries("L", entries, ids); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// update_policy_from is batched only beside a retire_tee.
	promote := vaultBatchEntry{Operation: "promote", Handle: app + "k2", Target: hex64, Members: m}
	for name, entries := range map[string][]vaultBatchEntry{
		"update_policy_from alone":          {narrow},
		"update_policy_from with a promote": {narrow, promote},
		"a wrong update_policy_from beside a retire": {retire(app + "f5/derive"),
			func() vaultBatchEntry { e := narrow; e.Target = pd; return e }()},
		"current_policy on a retire_tee": {func() vaultBatchEntry { e := retire(app + "f5/derive"); e.CurrentPolicy = current; return e }()},
		// Checked as one approval, it still may not outlive the batch.
		"update_policy_from held past the batch": {retire(app + "f5/derive"),
			func() vaultBatchEntry { e := narrow; e.TTLSeconds = 3600; return e }()},
	} {
		if _, err := validateVaultBatchEntries("L", entries, ids); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// Without a retire_tee, the batch rules are as before: a policy update
	// may sit beside a promote, on any key.
	plainNoApp := plain
	plainNoApp.Handle = "k3"
	if _, err := validateVaultBatchEntries("L", []vaultBatchEntry{plainNoApp,
		{Operation: "promote", Handle: "k2", Target: hex64, Members: m}}, ids); err != nil {
		t.Errorf("update_policy with a promote: %v", err)
	}
}
