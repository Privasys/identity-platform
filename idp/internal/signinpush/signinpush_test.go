// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package signinpush

import (
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/Privasys/idp/internal/pushseal"
	"github.com/Privasys/idp/internal/store"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

// One push per phone with a key, sealed to it; the lock screen text is
// fixed; the reference travels only sealed.
func TestMessages(t *testing.T) {
	xsk, err := hpke.MLKEM768X25519().GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	xpub := base64.RawURLEncoding.EncodeToString(xsk.PublicKey().Bytes())
	esk, _ := ecdh.X25519().GenerateKey(rand.Reader)
	epub := base64.RawURLEncoding.EncodeToString(esk.PublicKey().Bytes())
	targets := []store.PushTarget{
		{Token: "t-xwing", XWingPub: xpub, EncPub: epub, DeviceTag: "tag1"},
		{Token: "t-x25519", EncPub: epub},
		{Token: "t-none"},
	}
	exp := time.Now().Add(5 * time.Minute)
	msgs := Messages(targets, "alice", "sid-secret-ref", exp)
	if len(msgs) != 2 || msgs[0].Token != "t-xwing" || msgs[1].Token != "t-x25519" {
		t.Fatalf("messages: %+v", msgs)
	}
	for _, m := range msgs {
		if m.Title != Title || m.Body != Body || m.Data["type"] != Type {
			t.Fatalf("visible: %+v", m)
		}
		for k, v := range m.Data {
			if strings.Contains(v, "sid-secret-ref") || strings.Contains(v, "alice") {
				t.Fatalf("%s carries the reference or identity in the clear", k)
			}
		}
	}
	want := Payload{V: 1, Type: Type, Ref: "sid-secret-ref", Exp: exp.Unix()}

	// X-Wing: opens with the phone's key, bound to type, identity, phone, push id.
	raw, _ := base64.RawURLEncoding.DecodeString(msgs[0].Data["sealed_v2"])
	r, err := hpke.NewRecipient(raw[:pushseal.EncLen], xsk, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte(pushseal.Info))
	if err != nil {
		t.Fatal(err)
	}
	pt, err := r.Open(pushseal.AAD(Type, "alice", "tag1", msgs[0].Data["push_id"]), raw[pushseal.EncLen:])
	var got Payload
	if err != nil || json.Unmarshal(pt, &got) != nil || got != want {
		t.Fatalf("X-Wing payload: %v %+v", err, got)
	}

	// X25519, as older pushes.
	raw, _ = base64.RawURLEncoding.DecodeString(msgs[1].Data["sealed"])
	shared, _ := esk.ECDH(mustX25519(t, raw[:32]))
	key := make([]byte, chacha20poly1305.KeySize)
	io.ReadFull(hkdf.New(sha256.New, shared, nil, []byte(pushseal.X25519Info)), key)
	aead, _ := chacha20poly1305.NewX(key)
	pt, err = aead.Open(nil, raw[32:32+chacha20poly1305.NonceSizeX], raw[32+chacha20poly1305.NonceSizeX:], []byte(Type))
	got = Payload{}
	if err != nil || json.Unmarshal(pt, &got) != nil || got != want {
		t.Fatalf("X25519 payload: %v %+v", err, got)
	}
}

func mustX25519(t *testing.T, b []byte) *ecdh.PublicKey {
	k, err := ecdh.X25519().NewPublicKey(b)
	if err != nil {
		t.Fatal(err)
	}
	return k
}
