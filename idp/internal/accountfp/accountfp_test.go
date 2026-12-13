// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package accountfp

import (
	"strings"
	"testing"
)

func TestTheFingerprintIsStableInATeamAndUnrelatedAcrossTeams(t *testing.T) {
	f := New([]byte("k"))
	user := "0123456789abcdef0123456789abcdef"
	a := f.Of(AppTeam("privasys-platform", "app-1"), user)
	if again := f.Of(AppTeam("privasys-platform", "app-1"), user); again != a {
		t.Fatal("the same person in the same team got two fingerprints")
	}
	b := f.Of(AppTeam("privasys-platform", "app-2"), user)
	c := f.Of(AppTeam("other-platform", "app-1"), user)
	if a == b || a == c || b == c {
		t.Fatal("two teams share a fingerprint")
	}
	if a[:8] == b[:8] || a[len(a)-8:] == b[len(b)-8:] {
		t.Fatal("the shown parts of two teams' fingerprints match")
	}
	if other := New([]byte("k2")).Of(AppTeam("privasys-platform", "app-1"), user); other == a {
		t.Fatal("another key gives the same fingerprint")
	}
	for _, fp := range []string{a, b, c} {
		if !Valid(fp) || len(fp) != Len {
			t.Fatalf("shape: %q", fp)
		}
	}
}

// Length prefixes keep the fields apart: moving a boundary changes the input.
func TestTheFieldsCannotShift(t *testing.T) {
	f := New([]byte("k"))
	if f.Of([]string{"ab", "c"}, "u") == f.Of([]string{"a", "bc"}, "u") {
		t.Fatal("scope parts shift")
	}
	if f.Of([]string{"a"}, "bu") == f.Of([]string{"ab"}, "u") {
		t.Fatal("scope and user shift")
	}
	if f.Of([]string{"a", ""}, "u") == f.Of([]string{"a"}, "u") {
		t.Fatal("an empty part is lost")
	}
}

func TestTheShortFormShowsBothEndsOfTheFingerprintNeverTheID(t *testing.T) {
	f := New([]byte("k"))
	user := "0123456789abcdef0123456789abcdef"
	fp := f.Of(AppTeam("aud", "app"), user)
	s := Short(fp)
	if s != fp[:8]+"…"+fp[len(fp)-8:] {
		t.Fatalf("short: %q", s)
	}
	if strings.Contains(s, user[:8]) || strings.Contains(s, user[len(user)-8:]) {
		t.Fatal("the short form shows part of the raw id")
	}
}

// A vector for the wallet and other readers of the format.
func TestVector(t *testing.T) {
	got := New([]byte("privasys-test-key")).Of(AppTeam("privasys-platform", "0123abcd"), "fedcba9876543210fedcba9876543210")
	if !Valid(got) {
		t.Fatalf("vector shape: %q", got)
	}
	// Checked independently (Node crypto HMAC, the same length-prefixed fields).
	if want := "jzqzib5jsdywlc3incr733cxbecapddewsmgxaj5yc6iggcu"; got != want {
		t.Fatalf("vector: %s", got)
	}
}

func TestValid(t *testing.T) {
	for _, s := range []string{"", strings.Repeat("a", 47), strings.Repeat("a", 49), strings.Repeat("a", 52), strings.Repeat("A", 48), strings.Repeat("a", 47) + "1", strings.Repeat("a", 47) + "="} {
		if Valid(s) {
			t.Errorf("valid: %q", s)
		}
	}
	if !Valid(strings.Repeat("a", 46) + "27") {
		t.Error("a well-formed fingerprint is refused")
	}
}
