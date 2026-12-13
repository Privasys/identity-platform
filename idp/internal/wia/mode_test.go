// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package wia

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"slices"
	"testing"
)

// Every mode but "soft" is strict, so a missing or mistyped setting fails
// closed: the soft-only fallbacks are refused.
func TestOnlySoftByNameIsSoft(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubRaw := elliptic.Marshal(elliptic.P256(), key.X, key.Y)
	challenge := []byte("challenge")
	tokenOnly := Attestation{IntegrityToken: "anything"}
	assertionOnly := Attestation{AttObjectB64: "AQID"}

	for _, mode := range []string{"", "strict", "Strict", "SOFT", "soft ", "off"} {
		p := AttestPolicy{Mode: mode, AndroidAllowTEE: true}
		if !p.Strict() {
			t.Errorf("mode %q is not strict", mode)
		}
		if _, err := ValidateDevice("android", tokenOnly, challenge, pubRaw, &key.PublicKey, p); err == nil {
			t.Errorf("mode %q accepts an integrity token unchecked", mode)
		}
		if _, err := ValidateDevice("ios", assertionOnly, challenge, pubRaw, &key.PublicKey, p); err == nil {
			t.Errorf("mode %q accepts bytes that are not an attestation object", mode)
		}
	}

	soft := AttestPolicy{Mode: "soft", AndroidAllowTEE: true}
	if soft.Strict() {
		t.Fatal("soft is strict")
	}
	if _, err := ValidateDevice("android", tokenOnly, challenge, pubRaw, &key.PublicKey, soft); err != nil {
		t.Errorf("soft refuses what it is meant to let through: %v", err)
	}
}

func TestMissingForStrictNamesWhatIsMissing(t *testing.T) {
	got := AttestPolicy{AppleTeamID: "T", AndroidPackage: "p"}.MissingForStrict()
	want := []string{"AppleRootPEM", "AppleBundleID", "AndroidRootPEM"}
	if !slices.Equal(got, want) {
		t.Fatalf("missing = %v, want %v", got, want)
	}
	full := AttestPolicy{AppleRootPEM: "r", AppleTeamID: "T", AppleBundleID: "b", AndroidRootPEM: "r", AndroidPackage: "p"}
	if m := full.MissingForStrict(); len(m) != 0 {
		t.Fatalf("missing = %v, want none", m)
	}
}
