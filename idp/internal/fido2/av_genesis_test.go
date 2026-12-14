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

// The av_genesis vector the attribute verifier checks against: a genesis
// statement, its target, the binding text and the vault_op.
func TestAvGenesisBindingVector(t *testing.T) {
	r := func(s string) string { return strings.Repeat(s, 32) }
	const appID = "304e0fe6-2f80-473a-a8c7-68916de8db65"
	stmt := `{"app_id":"` + appID + `","image_digest":"sha256:` + r("5a") + `","constellation_id":"c-test",` +
		`"mrenclave":"` + r("6b") + `","n":4,"members":["` + r("11") + `","` + r("22") + `","` + r("33") + `","` + r("44") + `"],` +
		`"handles":["apps.privasys.org/` + appID + `/f5/anchor","apps.privasys.org/` + appID + `/f5/derive"],` +
		`"nonce":"c3RhdGVtZW50LW5vbmNlLTE","exp":1797300600}`
	jcs, err := vaultbinding.CanonicalJSON([]byte(stmt))
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(append([]byte("privasys-av-genesis/v1\n"), jcs...))
	const target = "48fb69678efcf3bc2747467beeb1fe1d5986963db70f9ae878b782815d575e85"
	if got := hex.EncodeToString(sum[:]); got != target {
		t.Fatalf("target %s", got)
	}
	b := vaultbinding.BindingV2{
		Members: []string{r("44"), r("11"), r("33"), r("22")},
		Op:      vaultbinding.BindAvGenesis, Handle: appID, Target: target,
		Approver: vaultbinding.OidcApprover(0, "owner-sub-example"),
		Nonce:    "AAECAwQFBgcICQoLDA0ODw", Exp: 1797300000,
	}
	want := "privasys-vault-approval/v2\n4\n" + r("11") + "\n" + r("22") + "\n" + r("33") + "\n" + r("44") +
		"\nav_genesis\n" + appID + "\n" + target + "\n0\noidc:0:owner-sub-example\n-\nAAECAwQFBgcICQoLDA0ODw\n1797300000"
	txt, err := b.Text()
	if err != nil || txt != want {
		t.Fatalf("text %q %v", txt, err)
	}
	op, err := b.VaultOp()
	if err != nil || op != "acEXDDAnEgjc06dzQTW5JlTuX8F4nsjyT5QHO2v2g8E" {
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
