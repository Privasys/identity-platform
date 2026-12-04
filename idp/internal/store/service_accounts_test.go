// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package store

import (
	"path/filepath"
	"slices"
	"testing"
	"time"
)

// An account from before the columns keeps its key and what it asks for.
func TestOldServiceAccountsKeepWorking(t *testing.T) {
	path := filepath.Join(t.TempDir(), "idp.db")
	db, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`DROP TABLE service_accounts`,
		`CREATE TABLE service_accounts (account_id TEXT PRIMARY KEY, display_name TEXT NOT NULL DEFAULT '', public_key TEXT NOT NULL,
			key_id TEXT NOT NULL DEFAULT '', created_at DATETIME DEFAULT CURRENT_TIMESTAMP)`,
		`INSERT INTO service_accounts (account_id, display_name, public_key, key_id) VALUES ('sa', 'old', 'pem', 'kid')`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()
	for range 2 { // and the migration runs once
		if db, err = Open(path); err != nil {
			t.Fatal(err)
		}
		a, err := db.ServiceAccountByID("sa")
		if err != nil {
			t.Fatal(err)
		}
		if a.KeyID != "kid" || a.PublicKey != "pem" || a.PrevKeyID != "" ||
			!slices.Equal(a.Audiences, []string{"attestation-server", "privasys-platform", "privasys-platform-test"}) {
			t.Fatalf("%+v", a)
		}
		if err := db.SetServiceAccountAudiences("sa", a.Audiences); err != nil {
			t.Fatal(err)
		}
		// Ending what was before keeps the id its service knows.
		if id, err := db.SetServiceAccountKey("sa", "derived", "pem", time.Time{}); err != nil || id != "kid" {
			t.Fatalf("key id %q, %v", id, err)
		}
		db.Close()
	}
}
