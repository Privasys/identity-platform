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

func key(tp, user, client string, idx int64, tag string) Key {
	return Key{Thumbprint: tp, UserID: user, ClientID: client, JWK: `{"kty":"EC"}`, StatusURI: "https://v/status/i1/0", StatusIdx: idx, DeviceTag: tag}
}

func pending(t *testing.T, s *Store) map[int64]bool {
	rs, err := s.Pending(100)
	if err != nil {
		t.Fatal(err)
	}
	out := map[int64]bool{}
	for _, r := range rs {
		out[r.StatusIdx] = true
	}
	return out
}

func TestRegisterOnFirstUseThenAccept(t *testing.T) {
	s := open(t)
	reg, err := s.Accept(key("k1", "alice", "app", 1, "phoneA"), "")
	if err != nil || !reg {
		t.Fatalf("first use: %v %v", reg, err)
	}
	reg, err = s.Accept(key("k1", "alice", "app", 1, "phoneA"), "")
	if err != nil || reg {
		t.Fatalf("second use: %v %v", reg, err)
	}
}

func TestKeyOfAnotherAccountRefused(t *testing.T) {
	s := open(t)
	if _, err := s.Accept(key("k1", "alice", "app", 1, "phoneA"), ""); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Accept(key("k1", "bob", "app", 1, "phoneB"), ""); !errors.Is(err, ErrOtherAccount) {
		t.Fatalf("another account: %v", err)
	}
	if _, err := s.Accept(key("k1", "alice", "app2", 1, "phoneA"), ""); !errors.Is(err, ErrOtherAccount) {
		t.Fatalf("another app: %v", err)
	}
	if _, err := s.Accept(key("k1", "alice", "app", 2, "phoneA"), ""); !errors.Is(err, ErrOtherAccount) {
		t.Fatalf("another status entry: %v", err)
	}
}

func TestTombstone(t *testing.T) {
	s := open(t)
	s.Accept(key("k1", "alice", "app", 1, "phoneA"), "")
	if n, err := s.RemoveClient("alice", "app"); err != nil || n != 1 {
		t.Fatalf("remove: %d %v", n, err)
	}
	for _, user := range []string{"alice", "bob"} {
		if _, err := s.Accept(key("k1", user, "app", 1, "phoneA"), ""); err == nil {
			t.Fatalf("%s re-registered a removed key", user)
		}
	}
	if !pending(t, s)[1] {
		t.Fatal("removal did not queue the index")
	}
}

func TestReplace(t *testing.T) {
	s := open(t)
	s.Accept(key("k1", "alice", "app", 1, "phoneA"), "")
	s.Accept(key("kb", "bob", "app", 9, "phoneB"), "")
	if _, err := s.Accept(key("k2", "alice", "app", 2, "phoneA"), "kb"); !errors.Is(err, ErrReplaces) {
		t.Fatalf("replacing another account's key: %v", err)
	}
	if _, err := s.Accept(key("k2", "alice", "app", 2, "phoneA"), "k1"); err != nil {
		t.Fatal(err)
	}
	p := pending(t, s)
	if !p[1] || p[9] || p[2] {
		t.Fatalf("queue after replace: %v", p)
	}
	if _, err := s.Accept(key("k1", "alice", "app", 1, "phoneA"), ""); !errors.Is(err, ErrRemoved) {
		t.Fatalf("the replaced key still works: %v", err)
	}
}

func TestRemoveDeviceOnlyThatDevice(t *testing.T) {
	s := open(t)
	s.Accept(key("a1", "alice", "app", 1, "phoneA"), "")
	s.Accept(key("a2", "alice", "app2", 2, "phoneB"), "")
	s.Accept(key("b1", "bob", "app", 3, "phoneA"), "") // another account, same tag text
	if n, err := s.RemoveDevice("alice", "phoneA"); err != nil || n != 1 {
		t.Fatalf("remove device: %d %v", n, err)
	}
	p := pending(t, s)
	if !p[1] || p[2] || p[3] {
		t.Fatalf("queue: %v", p)
	}
}

func TestQueueSentAndAbandon(t *testing.T) {
	s := open(t)
	s.Accept(key("a1", "alice", "app", 1, "phoneA"), "")
	s.Accept(key("a2", "alice", "app", 2, "phoneA"), "")
	s.RemoveUser("alice")
	rs, _ := s.Pending(10)
	if len(rs) != 2 {
		t.Fatalf("pending %d", len(rs))
	}
	s.Failed([]int64{rs[0].ID}, "503")
	if rs2, _ := s.Pending(10); len(rs2) != 2 || rs2[0].Attempts != 1 {
		t.Fatalf("a failed revocation must stay queued: %+v", rs2)
	}
	s.Sent([]int64{rs[0].ID})
	s.Abandon([]int64{rs[1].ID}, "400")
	if rs3, _ := s.Pending(10); len(rs3) != 0 {
		t.Fatalf("still pending: %+v", rs3)
	}
	// Removing again queues nothing new.
	s.RemoveUser("alice")
	if rs4, _ := s.Pending(10); len(rs4) != 0 {
		t.Fatalf("queued twice: %+v", rs4)
	}
}
