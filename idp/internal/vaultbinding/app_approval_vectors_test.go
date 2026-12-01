// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

package vaultbinding

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

// testdata/app_approval_vectors.json is Vaults' (wire formats §16.4, Mini
// 8e14bd4: enclave-os-vault/testdata/app_approval_vectors.json): the approval
// of an app's policy, with no vault members, and the texts that must not pass
// for it.
func TestAppApprovalVectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/app_approval_vectors.json")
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
			Text     string `json:"text"`
			VaultOp  string `json:"vault_op"`
		} `json:"app_policy"`
		Refused []struct {
			Name     string   `json:"name"`
			Members  []string `json:"members"`
			Text     string   `json:"text"`
			VaultOp  string   `json:"vault_op"`
			Document string   `json:"document"`
			Where    string   `json:"where"`
		} `json:"refused"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	a := v.AppPolicy
	// The target is the digest of the document bytes exactly as signed.
	sum := sha256.Sum256([]byte(a.Document))
	if got := hex.EncodeToString(sum[:]); got != a.Target {
		t.Fatalf("target %s, want %s", got, a.Target)
	}
	b := BindingV2{
		Op:            BindAppPolicy,
		Handle:        "app:" + a.AppID + ":policy",
		Target:        a.Target,
		PolicyVersion: a.Seq,
		Approver:      a.Approver,
		Nonce:         a.Nonce,
		Exp:           a.Exp,
	}
	text, err := b.Text()
	if err != nil {
		t.Fatal(err)
	}
	if text != a.Text {
		t.Fatalf("text\n%q\nwant\n%q", text, a.Text)
	}
	op, _ := b.VaultOp()
	if op != a.VaultOp {
		t.Fatalf("vault_op %s, want %s", op, a.VaultOp)
	}

	// An app approval with members, or a vault approval without, is no text.
	withMembers := b
	withMembers.Members = []string{"1111111111111111111111111111111111111111111111111111111111111111"}
	if _, err := withMembers.Text(); err == nil {
		t.Fatal("an app approval naming members built a text")
	}
	vault := b
	vault.Op = BindPromote
	if _, err := vault.Text(); err == nil {
		t.Fatal("a vault approval naming no members built a text")
	}
	// Each refused text differs from the app's own.
	for _, r := range v.Refused {
		if r.Text != "" && r.Text == a.Text {
			t.Errorf("%s: the same text as the approved one", r.Name)
		}
		if r.VaultOp != "" && r.VaultOp == a.VaultOp {
			t.Errorf("%s: the same vault_op as the approved one", r.Name)
		}
	}
}
