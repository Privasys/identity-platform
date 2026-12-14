// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package fido2

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/Privasys/idp/internal/vaultbinding"
)

// The av_genesis vector shared with the attribute verifier
// (container-app-attribute-verifier a1f391e, internal/vaultbind/genesis_test.go)
// and the wallet: a genesis statement, its target, the binding text and the
// vault_op.
func TestAvGenesisBindingVector(t *testing.T) {
	r := func(s string) string { return strings.Repeat(s, 32) }
	const appID = "304e0fe6-2f80-473a-a8c7-68916de8db65"
	// The statement as the verifier writes it, already in JCS form.
	stmt := `{"app_id":"` + appID + `","constellation_id":"c-test","exp":1797300600,` +
		`"handles":["apps.privasys.org/304e0fe62f80473aa8c768916de8db65/anchors/issuance-0011223344556677",` +
		`"apps.privasys.org/304e0fe62f80473aa8c768916de8db65/f5/derive"],"image_digest":"` + r("5a") + `",` +
		`"members":[{"endpoint":"198.51.100.1:54330","member_id":"` + r("11") + `"},` +
		`{"endpoint":"198.51.100.2:54330","member_id":"` + r("22") + `"},` +
		`{"endpoint":"198.51.100.3:54330","member_id":"` + r("33") + `"}],` +
		`"mrenclave":"` + r("6b") + `","n":3,"nonce":"c3RhdGVtZW50LW5vbmNlLWZvci10aGUtZ2VuZXNpcy0"}`
	jcs, err := vaultbinding.CanonicalJSON([]byte(stmt))
	if err != nil || string(jcs) != stmt {
		t.Fatalf("the statement is not in JCS form: %v", err)
	}
	sum := sha256.Sum256(append([]byte("privasys-av-genesis/v1\n"), jcs...))
	const target = "7655a2f32c59fa4cec264f36e481695eaf2d883dcc7a139e47d28daf9d4070b3"
	if got := hex.EncodeToString(sum[:]); got != target {
		t.Fatalf("target %s", got)
	}
	b := vaultbinding.BindingV2{
		Members: []string{r("33"), r("11"), r("22")},
		Op:      vaultbinding.BindAvGenesis, Handle: appID, Target: target,
		Approver: vaultbinding.OidcApprover(0, "owner-sub-example"),
		Nonce:    "AAECAwQFBgcICQoLDA0ODw", Exp: 1797300300,
	}
	want := "privasys-vault-approval/v2\n3\n" + r("11") + "\n" + r("22") + "\n" + r("33") +
		"\nav_genesis\n" + appID + "\n" + target + "\n0\noidc:0:owner-sub-example\n-\nAAECAwQFBgcICQoLDA0ODw\n1797300300"
	txt, err := b.Text()
	if err != nil || txt != want {
		t.Fatalf("text %q %v", txt, err)
	}
	op, err := b.VaultOp()
	if err != nil || op != "JV3fqds8xWNTOWqBkzpImMSzhsRw7aAMu61dQhZrI7o" {
		t.Fatalf("vault_op %s %v", op, err)
	}
}

// An av_genesis names its vaults, binds a 64-hex statement digest at policy
// version 0, is the owner's passkey approval, and is one approval each.
func TestAvGenesisFields(t *testing.T) {
	m := []string{strings.Repeat("11", 32)}
	ok := vaultV2Fields{Operation: "av_genesis", Handle: "304e0fe6-2f80-473a-a8c7-68916de8db65", Target: strings.Repeat("ab", 32), Members: m}
	if _, err := checkVaultV2Fields(ok, false); err != nil {
		t.Fatalf("an av_genesis: %v", err)
	}
	if _, err := checkVaultV2Fields(ok, true); err == nil {
		t.Error("in a batch: accepted")
	}
	bad := map[string]func(*vaultV2Fields){
		"no members":     func(f *vaultV2Fields) { f.Members = nil },
		"no target":      func(f *vaultV2Fields) { f.Target = "" },
		"short target":   func(f *vaultV2Fields) { f.Target = strings.Repeat("ab", 31) },
		"upper target":   func(f *vaultV2Fields) { f.Target = strings.Repeat("AB", 32) },
		"policy version": func(f *vaultV2Fields) { f.PolicyVersion = 1 },
		"a holder":       func(f *vaultV2Fields) { f.HolderID = "h"; f.HolderHead = strings.Repeat("ab", 32) },
	}
	for name, change := range bad {
		f := ok
		change(&f)
		if _, err := checkVaultV2Fields(f, false); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
