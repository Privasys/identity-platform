// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package signinpush

import (
	"crypto/hpke"
	"crypto/sha256"
	"encoding/base64"
	"reflect"
	"testing"
	"time"

	"github.com/Privasys/idp/internal/store"
)

// clearRings empties the rings and sets the clock for a test.
func clearRings(t *testing.T, at time.Time) *time.Time {
	t.Helper()
	ringsMu.Lock()
	rings = map[string]ring{}
	ringsMu.Unlock()
	clock := at
	now = func() time.Time { return clock }
	t.Cleanup(func() {
		now = time.Now
		ringsMu.Lock()
		rings = map[string]ring{}
		ringsMu.Unlock()
	})
	return &clock
}

// The key is the wallet's: base64url of SHA-256 over the type and the
// reference, 22 characters (notification-dismiss.ts, notificationKey).
func TestDismissKeyMatchesTheWallet(t *testing.T) {
	sum := sha256.Sum256([]byte("privasys-notification\x00sign-in\x00ref-1"))
	want := base64.RawURLEncoding.EncodeToString(sum[:])[:22]
	if got := DismissKey("ref-1"); got != want || len(got) != 22 {
		t.Fatalf("key %q, want %q", got, want)
	}
}

// Each phone gets its own push id: nothing in the clear is shared.
func TestMessagesGiveEachPhoneItsOwnPushID(t *testing.T) {
	targets := []store.PushTarget{
		{Token: "t1", XWingPub: testXWingPub(t), DeviceTag: "tag1"},
		{Token: "t2", XWingPub: testXWingPub(t), DeviceTag: "tag2"},
	}
	msgs := Messages(targets, "alice", "ref", time.Now().Add(5*time.Minute))
	if len(msgs) != 2 {
		t.Fatalf("messages: %d", len(msgs))
	}
	a, b := msgs[0].Data["push_id"], msgs[1].Data["push_id"]
	if a == "" || b == "" || a == b {
		t.Fatalf("push ids %q and %q", a, b)
	}
}

// A ring is kept until the sign-in lapses; a resend's ids join the first's.
func TestRingKeepsBothRingsUntilTheSignInLapses(t *testing.T) {
	t0 := time.Unix(1_800_000_000, 0)
	clock := clearRings(t, t0)
	key := DismissKey("ref")
	Remember("ref", t0.Add(5*time.Minute), map[string]string{"t1": "a1", "t2": "a2"})
	Remember("ref", t0.Add(5*time.Minute), map[string]string{"t1": "b1"})
	Remember("ref", t0.Add(5*time.Minute), map[string]string{"t1": "c1"}) // past one per ring: not kept
	want := map[string][]string{"t1": {"a1", "b1"}, "t2": {"a2"}}
	if got := PushIDs(key); !reflect.DeepEqual(got, want) {
		t.Fatalf("ids %v, want %v", got, want)
	}
	if PushIDs(DismissKey("other")) != nil {
		t.Fatal("a sign-in never rung has ids")
	}
	// What PushIDs returns is a copy.
	PushIDs(key)["t1"][0] = "x"
	if PushIDs(key)["t1"][0] != "a1" {
		t.Fatal("the ring was changed through its copy")
	}
	*clock = t0.Add(5 * time.Minute)
	if PushIDs(key) != nil {
		t.Fatal("kept past the sign-in's expiry")
	}
}

// An expiry far off is cut to ringMax; one already past is kept ringMin.
func TestRingBounds(t *testing.T) {
	t0 := time.Unix(1_800_000_000, 0)
	clock := clearRings(t, t0)
	Remember("far", t0.Add(24*time.Hour), map[string]string{"t": "f"})
	Remember("past", t0.Add(-time.Hour), map[string]string{"t": "p"})
	Remember("none", t0.Add(time.Hour), nil)
	if PushIDs(DismissKey("none")) != nil {
		t.Fatal("a ring that reached no phone is kept")
	}
	*clock = t0.Add(ringMin - time.Second)
	if PushIDs(DismissKey("past")) == nil {
		t.Fatal("a ring with a past expiry is not kept for a moment")
	}
	*clock = t0.Add(ringMin)
	if PushIDs(DismissKey("past")) != nil {
		t.Fatal("kept past ringMin")
	}
	*clock = t0.Add(ringMax - time.Second)
	if PushIDs(DismissKey("far")) == nil {
		t.Fatal("dropped before ringMax")
	}
	*clock = t0.Add(ringMax)
	if PushIDs(DismissKey("far")) != nil {
		t.Fatal("kept past ringMax")
	}
	// A new ring sweeps the lapsed ones.
	Remember("next", t0.Add(ringMax+5*time.Minute), map[string]string{"t": "n"})
	ringsMu.Lock()
	n := len(rings)
	ringsMu.Unlock()
	if n != 1 {
		t.Fatalf("%d rings kept, want 1", n)
	}
}

// Past maxRings a new sign-in's ring is not kept; a kept one still grows.
func TestRingMax(t *testing.T) {
	t0 := time.Unix(1_800_000_000, 0)
	clearRings(t, t0)
	ringsMu.Lock()
	for i := 0; i < maxRings; i++ {
		rings[string(rune(i))+"k"] = ring{ids: map[string][]string{}, until: t0.Add(time.Minute)}
	}
	ringsMu.Unlock()
	Remember("new", t0.Add(5*time.Minute), map[string]string{"t": "n"})
	if PushIDs(DismissKey("new")) != nil {
		t.Fatal("kept past maxRings")
	}
}

func testXWingPub(t *testing.T) string {
	t.Helper()
	sk, err := hpke.MLKEM768X25519().GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(sk.PublicKey().Bytes())
}
