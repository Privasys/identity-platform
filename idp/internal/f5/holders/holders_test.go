// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package holders

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/Privasys/idp/internal/store"
)

func open(t *testing.T) *Store {
	db, err := store.Open(filepath.Join(t.TempDir(), "idp.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	s, err := New(db.DB)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func key(tp, user, client, tag string) Key {
	return Key{Thumbprint: tp, UserID: user, ClientID: client, JWK: `{"kty":"EC"}`, DeviceTag: tag}
}

// live reports whether the key is still accepted for its account and app.
func live(t *testing.T, s *Store, k Key) bool {
	t.Helper()
	_, err := s.Accept(k, "")
	if err != nil && !errors.Is(err, ErrRemoved) {
		t.Fatalf("accept %s: %v", k.Thumbprint, err)
	}
	return err == nil
}

func TestRegisterOnFirstUseThenAccept(t *testing.T) {
	s := open(t)
	reg, err := s.Accept(key("k1", "alice", "app", "phoneA"), "")
	if err != nil || !reg {
		t.Fatalf("first use: %v %v", reg, err)
	}
	reg, err = s.Accept(key("k1", "alice", "app", "phoneA"), "")
	if err != nil || reg {
		t.Fatalf("second use: %v %v", reg, err)
	}
}

func TestKeyOfAnotherAccountRefused(t *testing.T) {
	s := open(t)
	if _, err := s.Accept(key("k1", "alice", "app", "phoneA"), ""); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Accept(key("k1", "bob", "app", "phoneB"), ""); !errors.Is(err, ErrOtherAccount) {
		t.Fatalf("another account: %v", err)
	}
	if _, err := s.Accept(key("k1", "alice", "app2", "phoneA"), ""); !errors.Is(err, ErrOtherAccount) {
		t.Fatalf("another app: %v", err)
	}
}

func TestTombstone(t *testing.T) {
	s := open(t)
	s.Accept(key("k1", "alice", "app", "phoneA"), "")
	if n, err := s.RemoveClient("alice", "app"); err != nil || n != 1 {
		t.Fatalf("remove: %d %v", n, err)
	}
	for _, user := range []string{"alice", "bob"} {
		if _, err := s.Accept(key("k1", user, "app", "phoneA"), ""); err == nil {
			t.Fatalf("%s re-registered a removed key", user)
		}
	}
}

func TestReplace(t *testing.T) {
	s := open(t)
	s.Accept(key("k1", "alice", "app", "phoneA"), "")
	s.Accept(key("kb", "bob", "app", "phoneB"), "")
	if _, err := s.Accept(key("k2", "alice", "app", "phoneA"), "kb"); !errors.Is(err, ErrReplaces) {
		t.Fatalf("replacing another account's key: %v", err)
	}
	if _, err := s.Accept(key("k2", "alice", "app", "phoneA"), "k1"); err != nil {
		t.Fatal(err)
	}
	if live(t, s, key("k1", "alice", "app", "phoneA")) {
		t.Fatal("the replaced key still works")
	}
	if !live(t, s, key("kb", "bob", "app", "phoneB")) {
		t.Fatal("another account's key was removed")
	}
}

func TestRemoveDeviceOnlyThatDevice(t *testing.T) {
	s := open(t)
	s.Accept(key("a1", "alice", "app", "phoneA"), "")
	s.Accept(key("a2", "alice", "app2", "phoneB"), "")
	s.Accept(key("b1", "bob", "app", "phoneA"), "") // another account, same tag text
	if n, err := s.RemoveDevice("alice", "phoneA"); err != nil || n != 1 {
		t.Fatalf("remove device: %d %v", n, err)
	}
	if live(t, s, key("a1", "alice", "app", "phoneA")) || !live(t, s, key("a2", "alice", "app2", "phoneB")) ||
		!live(t, s, key("b1", "bob", "app", "phoneA")) {
		t.Fatal("removed the wrong keys")
	}
}

func TestRemoveUserCountsLiveKeysOnce(t *testing.T) {
	s := open(t)
	s.Accept(key("a1", "alice", "app", "phoneA"), "")
	s.Accept(key("a2", "alice", "app2", "phoneA"), "")
	if n, _ := s.RemoveUser("alice"); n != 2 {
		t.Fatalf("removed %d", n)
	}
	if n, _ := s.RemoveUser("alice"); n != 0 {
		t.Fatalf("removed again %d", n)
	}
}
