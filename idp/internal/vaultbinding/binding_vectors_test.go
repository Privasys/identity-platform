// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

package vaultbinding

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

// testdata/binding_vectors.json is the vault's own output (enclave-os-vault
// testdata/v2_vectors.json, which a vault test asserts its code produces).
func TestBindingVectorsFromTheVault(t *testing.T) {
	raw, err := os.ReadFile("testdata/binding_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Billing struct {
			Issuer, Audience string
			BillingID        string `json:"billing_id"`
		} `json:"billing_id_implicit_v0"`
		Binding struct {
			Approver, Handle, Nonce, Op, Target, Text string
			Exp                                       int64
			HolderHead                                string `json:"holder_head"`
			Members                                   []string
			PolicyVersion                             uint64 `json:"policy_version"`
			VaultOp                                   string `json:"vault_op"`
		} `json:"binding_v2_update_policy_with_pd"`
		Identity struct {
			BillingID string `json:"billing_id"`
			MemberID  string `json:"member_id"`
			RD        string `json:"report_data_first_32_hex"`
		} `json:"identity_report_data"`
		Member struct {
			MemberID string `json:"member_id"`
			Pub      string `json:"public_key_sec1_hex"`
		} `json:"member_id"`
		Policy struct {
			JCS          string `json:"jcs"`
			PD           string `json:"pd"`
			PolicyAsSent string `json:"policy_as_sent"`
		} `json:"policy_digest"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}

	jcs, err := CanonicalJSON([]byte(v.Policy.PolicyAsSent))
	if err != nil {
		t.Fatal(err)
	}
	if string(jcs) != v.Policy.JCS {
		t.Errorf("JCS:\n got %s\nwant %s", jcs, v.Policy.JCS)
	}
	if pd, err := PolicyDigestJSON([]byte(v.Policy.PolicyAsSent)); err != nil || pd != v.Policy.PD {
		t.Errorf("PD %s (%v), want %s", pd, err, v.Policy.PD)
	}

	pub, _ := hex.DecodeString(v.Member.Pub)
	if mid, err := MemberID(pub); err != nil || mid != v.Member.MemberID {
		t.Errorf("member_id %s (%v), want %s", mid, err, v.Member.MemberID)
	}

	if rd := IdentityReportData(v.Identity.MemberID, v.Identity.BillingID); hex.EncodeToString(rd[:]) != v.Identity.RD {
		t.Errorf("identity report data %x, want %s", rd, v.Identity.RD)
	}
	if got := ImplicitBillingID(v.Billing.Issuer, v.Billing.Audience); got != v.Billing.BillingID {
		t.Errorf("implicit billing id %s, want %s", got, v.Billing.BillingID)
	}

	b := Binding{Members: v.Binding.Members, Op: BindingOp(v.Binding.Op), Handle: v.Binding.Handle,
		Target: v.Binding.Target, PolicyVersion: v.Binding.PolicyVersion, Approver: v.Binding.Approver,
		Nonce: v.Binding.Nonce, Exp: v.Binding.Exp}
	if v.Binding.HolderHead != "-" {
		b.HolderHead = v.Binding.HolderHead
	}
	if text, err := b.Text(); err != nil || text != v.Binding.Text {
		t.Errorf("binding text (%v):\n got %q\nwant %q", err, text, v.Binding.Text)
	}
	if op, _ := b.VaultOp(); op != v.Binding.VaultOp {
		t.Errorf("vault_op %s, want %s", op, v.Binding.VaultOp)
	}
	// update_policy_from: the target binds the replaced policy as well.
	var from struct {
		V struct {
			CurrentPD     string `json:"current_pd"`
			CurrentPolicy string `json:"current_policy_as_get_policy_returns_it"`
			NewPD         string `json:"new_pd"`
			Target        string `json:"target"`
		} `json:"binding_v2_update_policy_from"`
	}
	if err := json.Unmarshal(raw, &from); err != nil {
		t.Fatal(err)
	}
	if pd, err := PolicyDigestJSON([]byte(from.V.CurrentPolicy)); err != nil || pd != from.V.CurrentPD {
		t.Errorf("PD of the current policy %s (%v), want %s", pd, err, from.V.CurrentPD)
	}
	if got, err := UpdatePolicyFromTarget(from.V.CurrentPD, from.V.NewPD); err != nil || got != from.V.Target {
		t.Errorf("update_policy_from target %s (%v), want %s", got, err, from.V.Target)
	}

	if v.Binding.Target != v.Policy.PD {
		t.Error("the vector's binding is not over the vector's policy")
	}
}
