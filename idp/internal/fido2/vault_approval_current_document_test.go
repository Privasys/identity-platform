// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package fido2

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Privasys/idp/internal/vaultbinding"
)

const testCurrentDocument = `{"v":1,"app_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","seq":1,"constellation":{"mrenclave":"ab"}}`

// An app policy's policy in force is passed on as the text it came as; on
// another operation, over the bound, or not a JSON object, it is dropped.
func TestCurrentDocumentContext(t *testing.T) {
	if got := currentDocumentContext(string(vaultbinding.BindAppPolicy), testCurrentDocument); got != testCurrentDocument {
		t.Fatalf("app_policy: %q", got)
	}
	for _, op := range []string{"", "promote", "export", "update_policy_from", "delete_after"} {
		if got := currentDocumentContext(op, testCurrentDocument); got != "" {
			t.Errorf("%q: kept %q", op, got)
		}
	}
	big := `{"x":"` + strings.Repeat("a", profileContextMaxBytes) + `"}`
	for name, v := range map[string]string{
		"an array": `[1]`, "not JSON": `{"v":`, "a string": `"{}"`, "null": `null`, "trailing garbage": `{} x`, "over 64 KiB": big,
	} {
		if got := currentDocumentContext(string(vaultbinding.BindAppPolicy), v); got != "" {
			t.Errorf("%s: kept %q", name, got)
		}
	}
}

// A batch's app_policy entry carries it to the wallet in its context; the
// summary of a single one carries it too, and a promote's never does.
func TestCurrentDocumentReachesTheWallet(t *testing.T) {
	app := strings.Repeat("a", 32)
	doc := `{"v":1,"app_id":"` + app + `","seq":2}`
	sum := sha256.Sum256([]byte(doc))
	entries, err := validateVaultBatchEntries("Roll", []vaultBatchEntry{{
		Operation: "app_policy", Handle: "app:" + app + ":policy", Target: hex.EncodeToString(sum[:]), PolicyVersion: 2, Document: &doc,
		Context: vaultBatchContext{CurrentDocument: testCurrentDocument},
	}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(entries[0])
	var e struct {
		Context struct {
			CurrentDocument string `json:"current_document"`
		} `json:"context"`
	}
	if err := json.Unmarshal(raw, &e); err != nil || e.Context.CurrentDocument != testCurrentDocument {
		t.Fatalf("the entry the wallet gets: %s", raw)
	}

	s := vaultApprovalSummary{}.withCurrentDocument(string(vaultbinding.BindAppPolicy), testCurrentDocument)
	out, _ := json.Marshal(s)
	var got struct {
		CurrentDocument string `json:"current_document"`
	}
	if err := json.Unmarshal(out, &got); err != nil || got.CurrentDocument != testCurrentDocument {
		t.Fatalf("single summary: %s", out)
	}
	if s := (vaultApprovalSummary{}).withCurrentDocument("promote", testCurrentDocument); s.CurrentDocument != "" {
		t.Fatalf("a promote kept it: %q", s.CurrentDocument)
	}
}

// The push a vault approval sends never carries the policy in force (nor the
// document): its data is the routing type and the capability, nothing else,
// and no field of it holds either text. Only /pending serves them.
func TestCurrentDocumentNeverInThePush(t *testing.T) {
	app := strings.Repeat("a", 32)
	doc := `{"v":1,"app_id":"` + app + `","seq":2,"owners":["owner-sub"]}`
	s := vaultApprovalSummary{Operation: string(vaultbinding.BindAppPolicy), Handle: "app:" + app + ":policy"}.
		withDocument(&doc).withCurrentDocument(string(vaultbinding.BindAppPolicy), testCurrentDocument)
	if s.CurrentDocument == "" || s.Document == "" {
		t.Fatal("the summary should carry both for /pending")
	}
	m := vaultApprovalPushMessage("ExponentPushToken[x]", "op-123", s)
	if len(m.Data) != 2 || m.Data["type"] != "vault-approval" || m.Data["vault_op"] != "op-123" {
		t.Fatalf("push data: %v", m.Data)
	}
	all, _ := json.Marshal(m)
	for _, secret := range []string{testCurrentDocument, doc, `"constellation"`, "owner-sub", "current_document"} {
		if strings.Contains(string(all), secret) || strings.Contains(m.Title+m.Body, secret) {
			t.Fatalf("the push carries %q: %s", secret, all)
		}
	}
}
