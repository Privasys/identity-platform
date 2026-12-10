// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package pushseal

import (
	"bytes"
	"crypto/hpke"
	"encoding/base64"
	"testing"
)

func newKey(t *testing.T) (hpke.PrivateKey, string) {
	t.Helper()
	sk, err := hpke.MLKEM768X25519().GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return sk, base64.RawURLEncoding.EncodeToString(sk.PublicKey().Bytes())
}

func open(t *testing.T, sk hpke.PrivateKey, sealed string, info string, aad []byte) ([]byte, error) {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(sealed)
	if err != nil || len(raw) < EncLen+16 {
		t.Fatalf("sealed: %v %d", err, len(raw))
	}
	r, err := hpke.NewRecipient(raw[:EncLen], sk, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte(info))
	if err != nil {
		return nil, err
	}
	return r.Open(aad, raw[EncLen:])
}

func TestASealedPushOpensOnlyForItsTypeIdentityPhoneAndMessage(t *testing.T) {
	sk, pub := newKey(t)
	payload := []byte(`{"hello":"world"}`)
	sealed, err := Seal(pub, "app-message", "user-1", "tagA", "msg-1", payload)
	if err != nil {
		t.Fatal(err)
	}
	pt, err := open(t, sk, sealed, Info, AAD("app-message", "user-1", "tagA", "msg-1"))
	if err != nil || !bytes.Equal(pt, payload) {
		t.Fatalf("open: %v %q", err, pt)
	}
	for _, aad := range [][]byte{
		AAD("share-request", "user-1", "tagA", "msg-1"),
		AAD("app-message", "user-2", "tagA", "msg-1"),
		AAD("app-message", "user-1", "tagB", "msg-1"),
		AAD("app-message", "user-1", "tagA", "msg-2"),
	} {
		if _, err := open(t, sk, sealed, Info, aad); err == nil {
			t.Fatalf("opened with %q", aad)
		}
	}
	if _, err := open(t, sk, sealed, "privasys-device-pairing/v2", AAD("app-message", "user-1", "tagA", "msg-1")); err == nil {
		t.Fatal("opened under another info")
	}
}

func TestOnlyAnXWingPublicKeyIsAccepted(t *testing.T) {
	_, pub := newKey(t)
	if !ValidPublicKey(pub) {
		t.Fatal("a real key refused")
	}
	for _, bad := range []string{
		"",
		base64.RawURLEncoding.EncodeToString(make([]byte, 32)),
		base64.RawURLEncoding.EncodeToString(make([]byte, PublicKeyLen-1)),
		base64.RawURLEncoding.EncodeToString(make([]byte, PublicKeyLen+1)),
		"not base64!",
	} {
		if ValidPublicKey(bad) {
			t.Fatalf("accepted %q", bad[:min(len(bad), 20)])
		}
		if _, err := Seal(bad, "t", "u", "d", "m", []byte("x")); err == nil {
			t.Fatal("sealed to a bad key")
		}
	}
}
