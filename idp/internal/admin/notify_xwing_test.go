// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package admin

import (
	"crypto/hpke"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/Privasys/idp/internal/appmessages"
	"github.com/Privasys/idp/internal/pushseal"
	"github.com/Privasys/idp/internal/store"
)

type capture func(*http.Request) (*http.Response, error)

func (f capture) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// capturePushes records what each push sent to Expo carried, by token.
func capturePushes(t *testing.T) func() map[string]map[string]string {
	t.Helper()
	var mu sync.Mutex
	sent := map[string]map[string]string{}
	old := http.DefaultTransport
	http.DefaultTransport = capture(func(r *http.Request) (*http.Response, error) {
		raw, _ := io.ReadAll(r.Body)
		var msgs []struct {
			To   string            `json:"to"`
			Data map[string]string `json:"data"`
		}
		_ = json.Unmarshal(raw, &msgs)
		mu.Lock()
		for _, m := range msgs {
			sent[m.To] = m.Data
		}
		mu.Unlock()
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"data":[{"status":"ok","id":"t"}]}`)), Header: http.Header{}}, nil
	})
	t.Cleanup(func() { http.DefaultTransport = old })
	return func() map[string]map[string]string {
		mu.Lock()
		defer mu.Unlock()
		return sent
	}
}

func openV2(t *testing.T, sk hpke.PrivateKey, sealed string, aad []byte) string {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(sealed)
	if err != nil || len(raw) < pushseal.EncLen+16 {
		t.Fatalf("sealed: %v", err)
	}
	r, err := hpke.NewRecipient(raw[:pushseal.EncLen], sk, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte(pushseal.Info))
	if err != nil {
		t.Fatal(err)
	}
	pt, err := r.Open(aad, raw[pushseal.EncLen:])
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	return string(pt)
}

const (
	newTag = "phoneXphoneXphoneXphon"
	oldTag = "phoneYphoneYphoneYphon"
)

func TestAPhoneWithAnXWingKeyGetsItsOwnSealedCopyAndNeverTheOldOne(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "idp.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	msgs, err := appmessages.New(db.DB)
	if err != nil {
		t.Fatal(err)
	}
	sk, err := hpke.MLKEM768X25519().GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	xwingPub := base64.RawURLEncoding.EncodeToString(sk.PublicKey().Bytes())
	encPub := base64.RawURLEncoding.EncodeToString(append([]byte{9}, make([]byte, 31)...))
	if err := db.EnsureUser("holder"); err != nil {
		t.Fatal(err)
	}
	// The new phone registered both keys (it once had the X25519 one); the
	// old phone only the X25519 key.
	if err := db.UpsertDevicePushTarget("holder", newTag, "ExponentPushToken[new]", encPub, xwingPub); err != nil {
		t.Fatal(err)
	}
	if err := db.UpsertDevicePushTarget("holder", oldTag, "ExponentPushToken[old]", encPub, ""); err != nil {
		t.Fatal(err)
	}
	sent := capturePushes(t)

	if code := relayMessage(t, db, msgs, `{"kind":"request","path":"/requests/1"}`); code != http.StatusOK {
		t.Fatalf("notify: %d", code)
	}
	got := sent()
	newData, oldData := got["ExponentPushToken[new]"], got["ExponentPushToken[old]"]
	if newData == nil || oldData == nil {
		t.Fatalf("pushes: %v", got)
	}
	if newData["sealed"] != "" || newData["sealed_v2"] == "" || newData["push_id"] == "" {
		t.Fatalf("new phone: %v", newData)
	}
	if oldData["sealed"] == "" || oldData["sealed_v2"] != "" {
		t.Fatalf("old phone: %v", oldData)
	}
	pt := openV2(t, sk, newData["sealed_v2"], pushseal.AAD("app-message", "holder", newTag, newData["push_id"]))
	if !strings.Contains(pt, `"/requests/1"`) {
		t.Fatalf("payload: %s", pt)
	}

	// The listed copy: the new phone's own, bound to the message id, and the
	// X25519 copy only because an older phone is still registered.
	list := msgs.ListFor("holder")
	if len(list) != 1 {
		t.Fatalf("listed: %d", len(list))
	}
	m := list[0]
	if m.ID != newData["push_id"] || m.SealedByTag[newTag] == "" || m.SealedByTag[oldTag] != "" || m.Sealed == "" {
		t.Fatalf("listed copy: id %q tags %v x25519 %v", m.ID, len(m.SealedByTag), m.Sealed != "")
	}
	openV2(t, sk, m.SealedByTag[newTag], pushseal.AAD("app-message", "holder", newTag, m.ID))
}

func TestWithOnlyXWingPhonesNothingIsSealedToTheOldKey(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "idp.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	msgs, err := appmessages.New(db.DB)
	if err != nil {
		t.Fatal(err)
	}
	sk, _ := hpke.MLKEM768X25519().GenerateKey()
	xwingPub := base64.RawURLEncoding.EncodeToString(sk.PublicKey().Bytes())
	encPub := base64.RawURLEncoding.EncodeToString(append([]byte{9}, make([]byte, 31)...))
	if err := db.EnsureUser("holder"); err != nil {
		t.Fatal(err)
	}
	if err := db.UpsertDevicePushTarget("holder", newTag, "ExponentPushToken[new]", encPub, xwingPub); err != nil {
		t.Fatal(err)
	}
	// A later registration without the key keeps it: no downgrade.
	if err := db.UpsertDevicePushTarget("holder", newTag, "ExponentPushToken[new]", encPub, ""); err != nil {
		t.Fatal(err)
	}
	sent := capturePushes(t)
	if code := relayMessage(t, db, msgs, `{"kind":"request","path":"/requests/2"}`); code != http.StatusOK {
		t.Fatalf("notify: %d", code)
	}
	d := sent()["ExponentPushToken[new]"]
	if d["sealed"] != "" || d["sealed_v2"] == "" {
		t.Fatalf("push: %v", d)
	}
	if m := msgs.ListFor("holder")[0]; m.Sealed != "" {
		t.Fatal("an X25519 copy was kept with no phone needing it")
	}
}

func TestTheListGivesEachPhoneOnlyItsOwnCopy(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "idp.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	msgs, err := appmessages.New(db.DB)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := msgs.Put("holder", appmessages.Message{
		Kind: "request", SealedByTag: map[string]string{newTag: "COPY-X", oldTag: "COPY-Y"},
	}); err != nil {
		t.Fatal(err)
	}
	list := func(q string) string {
		rec := httptest.NewRecorder()
		appmessages.HandleList(msgs, func(http.ResponseWriter, *http.Request) string { return "holder" })(rec,
			httptest.NewRequest("GET", "/wallet/app-messages"+q, nil))
		return rec.Body.String()
	}
	if b := list("?device_tag=" + newTag); !strings.Contains(b, "COPY-X") || strings.Contains(b, "COPY-Y") {
		t.Fatalf("phone X: %s", b)
	}
	if b := list(""); strings.Contains(b, "COPY-") {
		t.Fatalf("no tag: %s", b)
	}
	if b := list("?device_tag=other"); strings.Contains(b, "COPY-") {
		t.Fatalf("unknown tag: %s", b)
	}
}
