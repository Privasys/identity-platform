// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package fido2

import (
	"strings"
	"testing"

	"github.com/Privasys/idp/internal/vaultbinding"
)

// The vault client's vector (enclave-vaults-client ff7da52,
// go/vault/retire_tee_vector_test.go): the same binding gives the same text
// and vault_op here.
func TestRetireTeeBindingVector(t *testing.T) {
	const digest = "b19293ee7215e846f3f885f56ba158049a5a078180c5a0eca91bc13d0b8414fb"
	b := vaultbinding.BindingV2{
		Members: []string{strings.Repeat("11", 32), strings.Repeat("22", 32), strings.Repeat("33", 32), strings.Repeat("44", 32)},
		Op:      vaultbinding.BindRetireTee, Handle: "apps.privasys.org/304e0fe62f80473aa8c768916de8db65/f5/derive",
		Target: digest, PolicyVersion: 3, Approver: "TestHolderId0123456789abcdefABCDEF-_xyzQ",
		HolderHead: strings.Repeat("ab", 32), Nonce: "AAECAwQFBgcICQoLDA0ODw", Exp: 1797300000,
	}
	want := "privasys-vault-approval/v2\n4\n" + strings.Repeat("11", 32) + "\n" + strings.Repeat("22", 32) + "\n" +
		strings.Repeat("33", 32) + "\n" + strings.Repeat("44", 32) + "\nretire_tee\n" +
		"apps.privasys.org/304e0fe62f80473aa8c768916de8db65/f5/derive\n" + digest + "\n3\n" +
		"TestHolderId0123456789abcdefABCDEF-_xyzQ\n" + strings.Repeat("ab", 32) + "\nAAECAwQFBgcICQoLDA0ODw\n1797300000"
	txt, err := b.Text()
	if err != nil || txt != want {
		t.Fatalf("text %q %v", txt, err)
	}
	op, err := b.VaultOp()
	if err != nil || op != "vExkNiP4vqP6qRtwi0crPFhuSruxwII5OrNz9J1P85Y" {
		t.Fatalf("vault_op %s %v", op, err)
	}
}

// A retire_tee names the profile retired by its 64-hex binding digest, as a
// promote does; anything else is refused.
func TestRetireTeeNeedsTheProfileDigest(t *testing.T) {
	m := []string{strings.Repeat("11", 32)}
	ok := vaultV2Fields{Operation: "retire_tee", Handle: "apps.privasys.org/x/f5/derive", Target: strings.Repeat("ab", 32), PolicyVersion: 3, Members: m}
	if _, err := checkVaultV2Fields(ok, false); err != nil {
		t.Fatalf("a retire_tee: %v", err)
	}
	for name, target := range map[string]string{
		"no target":  "",
		"short":      strings.Repeat("ab", 31),
		"upper case": strings.Repeat("AB", 32),
		"not hex":    strings.Repeat("zz", 32),
		"the dash":   "-",
	} {
		f := ok
		f.Target = target
		if _, err := checkVaultV2Fields(f, false); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
