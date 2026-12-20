// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

// Package signinpush sends a sign-in notification to every phone of an
// identity (oidc/notify.go, plans/signin-push-every-phone.md).
package signinpush

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"log"
	"time"

	"github.com/Privasys/idp/internal/push"
	"github.com/Privasys/idp/internal/pushseal"
	"github.com/Privasys/idp/internal/store"
)

// Type is the push's type, in the clear and in the sealed payload's AAD.
const Type = "sign-in"

// Title and Body are the fixed text the lock screen shows: nothing about the
// site or the browser.
const (
	Title = "Sign-in request"
	Body  = "Open Privasys Wallet to review this sign-in."
)

// maxSealed bounds a sealed payload in a push (base64url characters).
const maxSealed = 3000

// send is push.Notify; tests replace it.
var send = func(ctx context.Context, db *store.DB, userID string, m push.Message) error {
	return push.Notify(ctx, db, userID, m)
}

// Payload is what a phone opens: the sign-in's reference and when it lapses.
type Payload struct {
	V    int    `json:"v"`
	Type string `json:"type"`
	Ref  string `json:"ref"`
	Exp  int64  `json:"exp"`
}

// Messages builds one push per phone of userID: sealed to the phone's X-Wing
// key, else to the identity's X25519 key; a phone with neither is skipped
// (an old wallet or a stale registration, which keeps the relay path).
func Messages(targets []store.PushTarget, userID, ref string, exp time.Time) []push.Message {
	payload, _ := json.Marshal(Payload{V: 1, Type: Type, Ref: ref, Exp: exp.Unix()})
	var out []push.Message
	for _, t := range targets {
		data := map[string]string{"type": Type}
		switch {
		case t.XWingPub != "" && t.DeviceTag != "":
			// Its own push id per phone: one id on every phone of the holder
			// would tell the push services those phones are one person's.
			pushID, ok := newPushID()
			if !ok {
				continue
			}
			sl, err := pushseal.Seal(t.XWingPub, Type, userID, t.DeviceTag, pushID, payload)
			if err != nil || len(sl) > maxSealed {
				continue
			}
			data["sealed_v2"] = sl
			data["push_id"] = pushID
		case t.EncPub != "":
			sl, err := pushseal.SealX25519(t.EncPub, Type, payload)
			if err != nil || len(sl) > maxSealed {
				continue
			}
			data["sealed"] = sl
		default:
			continue
		}
		out = append(out, push.Message{Token: t.Token, Title: Title, Body: Body, Data: data})
	}
	return out
}

// newPushID draws a push id: 16 random bytes, base64url.
func newPushID() (string, bool) {
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return "", false
	}
	return base64.RawURLEncoding.EncodeToString(raw), true
}

// Ringer is oidc.SignInRinger over the database.
func Ringer(db *store.DB) func(userID, ref string, exp time.Time) {
	return func(userID, ref string, exp time.Time) {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		sent := 0
		ids := map[string]string{}
		for _, m := range Messages(db.GetPushTargets(userID), userID, ref, exp) {
			if err := send(ctx, db, userID, m); err != nil {
				log.Printf("signinpush: a send failed: %v", err)
				continue
			}
			if id := m.Data["push_id"]; id != "" {
				ids[m.Token] = id
			}
			sent++
		}
		// So the phones not answering can each be told their own id (ring.go).
		Remember(ref, exp, ids)
		// No identity, reference or site in the log: only how many.
		log.Printf("signinpush: a sign-in notification went to %d phone(s)", sent)
	}
}
