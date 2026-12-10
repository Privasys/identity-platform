// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package recovery

import (
	"bytes"
	"crypto/hpke"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func (r *bindRig) registerRaw(user string, body map[string]any) int {
	r.t.Helper()
	raw, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPost, "/push-token", bytes.NewReader(raw))
	req.Header.Set("Authorization", "Bearer wallet:"+user)
	w := httptest.NewRecorder()
	r.h.HandleRegisterPushToken(w, req)
	return w.Code
}

func TestAnXWingPushKeyIsExactlyOneAndBelongsToAPhone(t *testing.T) {
	r := newBindRig(t)
	sk, err := hpke.MLKEM768X25519().GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	pub := base64.RawURLEncoding.EncodeToString(sk.PublicKey().Bytes())
	const tag = "phoneAphoneAphoneAphon"
	for _, bad := range []map[string]any{
		// No phone named.
		{"push_token": "ExponentPushToken[a]", "xwing_pub": pub},
		// Not an X-Wing key.
		{"push_token": "ExponentPushToken[a]", "device_tag": tag, "xwing_pub": base64.RawURLEncoding.EncodeToString(make([]byte, 32))},
		{"push_token": "ExponentPushToken[a]", "device_tag": tag, "xwing_pub": base64.RawURLEncoding.EncodeToString(make([]byte, 1215))},
		{"push_token": "ExponentPushToken[a]", "device_tag": tag, "xwing_pub": "not base64!"},
	} {
		if code := r.registerRaw("alice", bad); code != http.StatusBadRequest {
			t.Fatalf("%v: %d", bad["xwing_pub"] != nil, code)
		}
	}
	// A phone holding no passkey of this identity: a session cannot make
	// one up to receive pushes on.
	if code := r.registerRaw("alice", map[string]any{"push_token": "ExponentPushToken[a]", "device_tag": tag, "xwing_pub": pub}); code != http.StatusForbidden {
		t.Fatalf("made-up phone: %d", code)
	}
	addCredential(t, r.db, "alice", "cred-a", tag)
	if code := r.registerRaw("alice", map[string]any{"push_token": "ExponentPushToken[a]", "device_tag": tag, "xwing_pub": pub}); code != http.StatusOK {
		t.Fatalf("good key: %d", code)
	}
	got := r.db.GetDevicePushTargets("alice", tag)
	if len(got) != 1 || got[0].XWingPub != pub {
		t.Fatalf("stored: %+v", got)
	}
	// A registration from the same phone without the key keeps it.
	if code := r.registerRaw("alice", map[string]any{"push_token": "ExponentPushToken[a]", "device_tag": tag}); code != http.StatusOK {
		t.Fatalf("re-register: %d", code)
	}
	if got := r.db.GetDevicePushTargets("alice", tag); got[0].XWingPub != pub {
		t.Fatal("the push key was dropped")
	}
	// Another identity naming alice's phone: it holds no passkey of bob's.
	if code := r.registerRaw("bob", map[string]any{"push_token": "ExponentPushToken[b]", "device_tag": tag, "xwing_pub": pub}); code != http.StatusForbidden {
		t.Fatalf("bob: %d", code)
	}
	if got := r.db.GetDevicePushTargets("alice", tag); got[0].Token != "ExponentPushToken[a]" {
		t.Fatal("bob's registration changed alice's target")
	}
	// A revoked phone (its passkeys deleted) can no longer register a key.
	if _, err := r.db.Exec("DELETE FROM credentials WHERE credential_id = ?", "cred-a"); err != nil {
		t.Fatal(err)
	}
	if code := r.registerRaw("alice", map[string]any{"push_token": "ExponentPushToken[a]", "device_tag": tag, "xwing_pub": pub}); code != http.StatusForbidden {
		t.Fatalf("revoked phone: %d", code)
	}
}
