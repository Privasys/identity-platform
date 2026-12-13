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
	got := AttestPolicy{AppleTeamID: "T"}.MissingForStrict()
	want := []string{"AppleRootPEM", "AppleBundleID", "Revoked"}
	if !slices.Equal(got, want) {
		t.Fatalf("missing = %v, want %v", got, want)
	}
	full := AttestPolicy{AppleRootPEM: "r", AppleTeamID: "T", AppleBundleID: "b", Revoked: &GoogleStatus{}}
	if m := full.MissingForStrict(); len(m) != 0 {
		t.Fatalf("missing = %v, want none", m)
	}
}

// In soft mode a platform named in StrictPlatforms is checked strictly and
// keeps its level; the others stay soft and unverified.
func TestStrictPlatformsInSoftMode(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubRaw := elliptic.Marshal(elliptic.P256(), key.X, key.Y)
	challenge := []byte("challenge")
	p := AttestPolicy{Mode: "soft", StrictPlatforms: []string{"ios"}, AndroidAllowTEE: true}
	if !p.StrictFor("ios") || p.StrictFor("android") {
		t.Fatal("StrictFor does not follow StrictPlatforms")
	}
	if _, err := ValidateDevice("ios", Attestation{AttObjectB64: "AQID"}, challenge, pubRaw, &key.PublicKey, p); err == nil {
		t.Error("a strict iOS accepts bytes that are not an attestation object")
	}
	level, err := ValidateDevice("android", Attestation{IntegrityToken: "x"}, challenge, pubRaw, &key.PublicKey, p)
	if err != nil || level != LevelUnverified {
		t.Errorf("a soft Android: level %q, err %v", level, err)
	}
	if !(AttestPolicy{Mode: "strict"}).StrictFor("android") {
		t.Error("strict mode is not strict for every platform")
	}
}
