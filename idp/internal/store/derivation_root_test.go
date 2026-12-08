// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package store

import (
	"path/filepath"
	"testing"
)

// The check value of the derivation root is written once, survives a reopen,
// and is never replaced.
func TestDerivationRootCheckIsWrittenOnce(t *testing.T) {
	path := filepath.Join(t.TempDir(), "idp.db")
	db, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok, err := db.DerivationRootCheck(); err != nil || ok {
		t.Fatalf("new database: ok=%t, %v", ok, err)
	}
	if err := db.RecordDerivationRootCheck(""); err == nil {
		t.Fatal("an empty check value was recorded")
	}
	if err := db.RecordDerivationRootCheck("aa"); err != nil {
		t.Fatal(err)
	}
	if err := db.RecordDerivationRootCheck("bb"); err == nil {
		t.Fatal("a recorded check value was replaced")
	}
	if err := db.RecordDerivationRootCheck("aa"); err == nil {
		t.Fatal("a check value was recorded twice")
	}
	db.Close()

	db, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if got, ok, err := db.DerivationRootCheck(); err != nil || !ok || got != "aa" {
		t.Fatalf("after reopen: %q, ok=%t, %v", got, ok, err)
	}
}
