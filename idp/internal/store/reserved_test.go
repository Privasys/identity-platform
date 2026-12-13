// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package store

import (
	"errors"
	"path/filepath"
	"testing"
)

func TestNoAccountIDTakesTheReservedPrefix(t *testing.T) {
	for id, want := range map[string]bool{
		"fido2:abc": true, "FIDO2:abc": true, "Fido2:": true, "fido2:": true,
		"fido2": false, "fido2abc": false, "google:fido2:x": false, "0123456789abcdef0123456789abcdef": false, "": false,
	} {
		if got := ReservedAccountID(id); got != want {
			t.Errorf("ReservedAccountID(%q) = %v, want %v", id, got, want)
		}
	}
	db, err := Open(filepath.Join(t.TempDir(), "idp.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.EnsureUser("fido2:someone"); !errors.Is(err, ErrReservedAccountID) {
		t.Fatalf("EnsureUser: %v", err)
	}
	if db.UserExists("fido2:someone") {
		t.Fatal("the account was made")
	}
	if err := db.AddServiceAccount("fido2:sa", "x", "k", "pk", nil); !errors.Is(err, ErrReservedAccountID) {
		t.Fatalf("AddServiceAccount: %v", err)
	}
	if err := db.EnsureUser("google:12345"); err != nil {
		t.Fatalf("a provider sign-in: %v", err)
	}
}
