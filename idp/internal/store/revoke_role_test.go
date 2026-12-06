// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package store

import (
	"path/filepath"
	"testing"
)

// The admin record and the log say "revoked" only when a role was held.
func TestRevokingARoleSaysWhetherItWasHeld(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "idp.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec("INSERT INTO users (user_id) VALUES ('acct-1')"); err != nil {
		t.Fatal(err)
	}
	if err := db.GrantRole("acct-1", "privasys-platform:app:a:approver", "test"); err != nil {
		t.Fatal(err)
	}
	for i, want := range []bool{true, false} {
		held, err := db.RevokeRole("acct-1", "privasys-platform:app:a:approver")
		if err != nil || held != want {
			t.Fatalf("revoke %d: held=%t (%v), want %t", i+1, held, err, want)
		}
	}
	if held, err := db.RevokeRole("nobody", "privasys-platform:app:a:approver"); err != nil || held {
		t.Fatalf("an unknown account: held=%t (%v)", held, err)
	}
}
