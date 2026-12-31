// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package store

import (
	"path/filepath"
	"testing"
	"time"
)

// A database from before auth_time and amr keeps its refresh tokens, which
// say nothing of either.
func TestRefreshTokenColumnsAreAdded(t *testing.T) {
	path := filepath.Join(t.TempDir(), "idp.db")
	db, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		"INSERT INTO users (user_id) VALUES ('acct-1')",
		"ALTER TABLE refresh_tokens DROP COLUMN auth_time",
		"ALTER TABLE refresh_tokens DROP COLUMN amr",
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.Exec("INSERT INTO refresh_tokens (token_hash, user_id, client_id, expires_at) VALUES ('old', 'acct-1', 'c', ?)", time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	db.Close()

	db, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if got, err := db.PeekRefreshToken("old"); err != nil || got.AuthTime != 0 || got.AMR != "" {
		t.Fatalf("old row: %+v %v", got, err)
	}
	want := RefreshToken{UserID: "acct-1", ClientID: "c", AuthTime: 1700000000, AMR: "webauthn"}
	if err := db.StoreRefreshToken("new", want, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if got, err := db.ConsumeRefreshToken("new"); err != nil || *got != want {
		t.Fatalf("new row: %+v %v", got, err)
	}
}
