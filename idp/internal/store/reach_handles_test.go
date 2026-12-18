// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package store

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestReachHandles(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "idp.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, u := range []string{"alice", "bob"} {
		if _, err := db.Exec("INSERT INTO users (user_id) VALUES (?)", u); err != nil {
			t.Fatal(err)
		}
	}
	h, err := db.MintReachHandle("alice", "client-a", "https://a.example")
	if err != nil || !strings.HasPrefix(h, ReachHandlePrefix) || len(h) != len(ReachHandlePrefix)+22 {
		t.Fatalf("mint: %q %v", h, err)
	}
	h2, _ := db.MintReachHandle("alice", "client-a", "https://a.example")
	if h2 == h {
		t.Fatal("two handles alike")
	}
	// Only the hash is kept.
	var n int
	db.QueryRow("SELECT COUNT(*) FROM reach_handles WHERE handle_hash = ? OR handle_hash = ?", h, h[len(ReachHandlePrefix):]).Scan(&n)
	if n != 0 {
		t.Fatal("a handle is stored in the clear")
	}
	if u, c, o, ok := db.ResolveReachHandle(h); !ok || u != "alice" || c != "client-a" || o != "https://a.example" {
		t.Fatalf("resolve: %s %s %s %v", u, c, o, ok)
	}
	for _, bad := range []string{"", "prh1.", "prh1.nope", h[len(ReachHandlePrefix):], h + "x"} {
		if _, _, _, ok := db.ResolveReachHandle(bad); ok {
			t.Errorf("resolved %q", bad)
		}
	}
	db.ForgetReachHandle(h)
	if _, _, _, ok := db.ResolveReachHandle(h); ok {
		t.Fatal("a forgotten handle resolves")
	}
	// A lapsed handle is gone.
	db.Exec("UPDATE reach_handles SET last_used_at = ?", time.Now().UTC().Add(-ReachHandleTTL-time.Hour))
	if _, _, _, ok := db.ResolveReachHandle(h2); ok {
		t.Fatal("a lapsed handle resolves")
	}
	// Forget all of one identity's, and with the account.
	a, _ := db.MintReachHandle("alice", "client-a", "https://a.example")
	b, _ := db.MintReachHandle("bob", "client-a", "https://a.example")
	db.ForgetReachHandles("alice")
	if _, _, _, ok := db.ResolveReachHandle(a); ok {
		t.Fatal("alice's handle outlived ForgetReachHandles")
	}
	if err := db.DeleteUserData("bob"); err != nil {
		t.Fatal(err)
	}
	if _, _, _, ok := db.ResolveReachHandle(b); ok {
		t.Fatal("bob's handle outlived his account")
	}
}
