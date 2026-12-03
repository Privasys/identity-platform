// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package sessions

import (
	"database/sql"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Privasys/idp/internal/store"
)

// A key lives up to a year and names its session. Services refuse it by the
// list of ended sessions, so the session stays in it when the account goes.
func TestTheKeysOfADeletedAccountStayEnded(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "idp.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	s, err := New(db)
	if err != nil {
		t.Fatal(err)
	}
	add := func(user, client string, ttl time.Duration) string {
		t.Helper()
		if err := db.EnsureUser(user); err != nil {
			t.Fatal(err)
		}
		ss, err := s.Create("", user, client, "the phone of "+user, ttl)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(`UPDATE sessions SET encauth_blob = ? WHERE sid = ?`, []byte("blob of "+user), ss.SID); err != nil {
			t.Fatal(err)
		}
		return ss.SID
	}
	key := add("acct-1", APIKeyClientID, APIKeyTTL)
	revoked := add("acct-1", APIKeyClientID, APIKeyTTL)
	other := add("acct-2", APIKeyClientID, APIKeyTTL)
	old := add("acct-1", "site", -31*24*time.Hour)
	if err := s.Revoke(revoked); err != nil {
		t.Fatal(err)
	}
	if err := db.DeleteUserData("acct-1"); err != nil {
		t.Fatal(err)
	}
	s.CleanupExpired()

	list, err := s.ListRevokedSince(time.Now().Add(-time.Hour).Unix())
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 2 || !slices.Contains(list, key) || !slices.Contains(list, revoked) {
		t.Fatalf("ended sessions %v, want the deleted account's two keys, not %s or %s", list, other, old)
	}

	// What is left names nobody.
	rows, err := db.Query(`SELECT * FROM sessions WHERE sid <> ?`, other)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	cols, _ := rows.Columns()
	for rows.Next() {
		vals, ptrs := make([]sql.NullString, len(cols)), make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			t.Fatal(err)
		}
		if row := fmt.Sprint(vals); strings.Contains(row, "acct-1") || strings.Contains(row, "api-key") {
			t.Errorf("left behind: %s", row)
		}
	}
}
