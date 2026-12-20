// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package signinpush

import (
	"crypto/sha256"
	"encoding/base64"
	"sync"
	"time"
)

// A ring is one sign-in's notifications: the push id each phone was given.
//
// Each phone gets its own push id, so nothing in the clear is the same on two
// phones of one holder (Apple, Google and Expo see every push). When the
// holder answers on one phone, /push/dismiss sends each other phone its own
// push id back, which it matches against the notification it shows without
// opening anything: a locked phone's keys stay shut, and it clears anyway.
//
// A sign-in rings at most twice (the first and one resend, oidc/notify.go),
// each time with new push ids: a phone's ids from both are kept, and all of
// them go back to it.
//
// Kept in memory only, for as long as the sign-in can be answered: a restart
// forgets it, and the other phones then clear the notification by the key, or
// when it lapses, as before.
type ring struct {
	ids   map[string][]string // push token to the push ids it was given
	until time.Time
}

const (
	// ringMax bounds how long a ring is kept, whatever the sign-in's expiry.
	ringMax = 15 * time.Minute
	// ringMin keeps a ring whose sign-in reports an expiry already past or too
	// close: the holder may still answer it in the next moments.
	ringMin = time.Minute
	// maxRings bounds the memory rings take; past it a new ring is not kept.
	maxRings = 20000
	// maxPerPhone bounds the ids kept for one phone: one per ring.
	maxPerPhone = 2
)

var (
	ringsMu sync.Mutex
	rings   = map[string]ring{}
	// now is time.Now; tests replace it.
	now = time.Now
)

// DismissKey is the key a wallet derives for a sign-in's notification
// (wallet/src/services/notification-dismiss.ts, notificationKey): a hash of
// the type and the reference, 22 base64url characters.
func DismissKey(ref string) string {
	sum := sha256.Sum256([]byte("privasys-notification\x00" + Type + "\x00" + ref))
	return base64.RawURLEncoding.EncodeToString(sum[:])[:22]
}

// Remember keeps the push id each phone was given for the sign-in ref until
// exp, within [ringMin, ringMax] from now, with those of an earlier ring of
// the same sign-in.
func Remember(ref string, exp time.Time, ids map[string]string) {
	if len(ids) == 0 {
		return
	}
	t := now()
	until := exp
	if until.Before(t.Add(ringMin)) {
		until = t.Add(ringMin)
	}
	if until.After(t.Add(ringMax)) {
		until = t.Add(ringMax)
	}
	ringsMu.Lock()
	defer ringsMu.Unlock()
	for k, r := range rings {
		if !t.Before(r.until) {
			delete(rings, k)
		}
	}
	key := DismissKey(ref)
	r, ok := rings[key]
	if !ok {
		if len(rings) >= maxRings {
			return
		}
		r = ring{ids: map[string][]string{}}
	}
	for token, id := range ids {
		if len(r.ids[token]) < maxPerPhone {
			r.ids[token] = append(r.ids[token], id)
		}
	}
	if until.After(r.until) {
		r.until = until
	}
	rings[key] = r
}

// PushIDs returns the push ids each phone was given for the sign-in whose
// dismiss key is key, by push token, or nil when no such ring is kept.
func PushIDs(key string) map[string][]string {
	ringsMu.Lock()
	defer ringsMu.Unlock()
	r, ok := rings[key]
	if !ok {
		return nil
	}
	if !now().Before(r.until) {
		delete(rings, key)
		return nil
	}
	out := make(map[string][]string, len(r.ids))
	for k, v := range r.ids {
		out[k] = append([]string(nil), v...)
	}
	return out
}
