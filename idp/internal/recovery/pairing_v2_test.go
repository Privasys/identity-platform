// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package recovery

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func readPairing(mux *http.ServeMux, slot, token string) *httptest.ResponseRecorder {
	req := httptest.NewRequest("GET", "/devices/pair/"+slot, nil)
	req.RemoteAddr = "203.0.113.7:4000"
	if token != "" {
		req.Header.Set("X-Pairing-Token", token)
	}
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec
}

type openedV2 struct {
	Slot      string `json:"slot"`
	ReadToken string `json:"read_token"`
}

func openV2(t *testing.T, mux *http.ServeMux) (openedV2, string) {
	t.Helper()
	pk := make([]byte, xwingPublicKeyLen)
	pk[0] = 7
	key := b64(pk)
	rec := call(mux, "POST", "/devices/pair", `{"version":2,"public_key":"`+key+`"}`, "")
	var p openedV2
	json.Unmarshal(rec.Body.Bytes(), &p)
	if rec.Code != http.StatusOK || p.Slot == "" || p.ReadToken == "" {
		t.Fatalf("open v2: %d %s", rec.Code, rec.Body)
	}
	return p, key
}

func TestPairingV2KeyIsPublicAndTheBlobIsTheCreatorsAlone(t *testing.T) {
	_, _, mux := devicesTestHandler(t)
	p, key := openV2(t, mux)

	// The phone that scanned the QR code fetches the key, without a token.
	rec := call(mux, "GET", "/devices/pair/"+p.Slot+"/key", "", "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), key) {
		t.Fatalf("key: %d", rec.Code)
	}
	if rec := call(mux, "PUT", "/devices/pair/"+p.Slot, `{"version":2,"blob":"c2VhbGVk"}`, "wallet:bob"); rec.Code != http.StatusOK {
		t.Fatalf("fill: %d %s", rec.Code, rec.Body)
	}
	// Someone who saw the QR code knows the slot, not the token: the slot
	// looks gone to them, and their attempts do not close it.
	for _, tok := range []string{"", "wrong", p.ReadToken + "x"} {
		if rec := readPairing(mux, p.Slot, tok); rec.Code != http.StatusNotFound || strings.Contains(rec.Body.String(), "c2VhbGVk") {
			t.Fatalf("read with %q: %d %s", tok, rec.Code, rec.Body)
		}
	}
	rec = readPairing(mux, p.Slot, p.ReadToken)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "c2VhbGVk") || strings.Contains(rec.Body.String(), "sender_public_key") {
		t.Fatalf("read: %d %s", rec.Code, rec.Body)
	}
	// Deleted on fetch: no second read, no key, no fill.
	if rec := readPairing(mux, p.Slot, p.ReadToken); rec.Code != http.StatusNotFound {
		t.Fatalf("read twice: %d", rec.Code)
	}
	if rec := call(mux, "GET", "/devices/pair/"+p.Slot+"/key", "", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("key after fetch: %d", rec.Code)
	}
	if rec := call(mux, "PUT", "/devices/pair/"+p.Slot, `{"version":2,"blob":"b3RoZXI"}`, "wallet:bob"); rec.Code != http.StatusNotFound {
		t.Fatalf("fill after fetch: %d", rec.Code)
	}
}

func TestPairingV2IsWrittenOnce(t *testing.T) {
	_, _, mux := devicesTestHandler(t)
	p, _ := openV2(t, mux)
	if rec := call(mux, "PUT", "/devices/pair/"+p.Slot, `{"version":2,"blob":"c2VhbGVk"}`, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("a slot filled without a session: %d", rec.Code)
	}
	if rec := call(mux, "PUT", "/devices/pair/"+p.Slot, `{"version":2,"blob":"c2VhbGVk"}`, "wallet:bob"); rec.Code != http.StatusOK {
		t.Fatalf("fill: %d", rec.Code)
	}
	if rec := call(mux, "PUT", "/devices/pair/"+p.Slot, `{"version":2,"blob":"b3RoZXI"}`, "wallet:mallory"); rec.Code != http.StatusConflict {
		t.Fatalf("overwrite: %d", rec.Code)
	}
	if rec := readPairing(mux, p.Slot, p.ReadToken); !strings.Contains(rec.Body.String(), "c2VhbGVk") {
		t.Fatalf("the first write must win: %s", rec.Body)
	}
}

func TestPairingVersionsDoNotMix(t *testing.T) {
	_, _, mux := devicesTestHandler(t)
	p, _ := openV2(t, mux)
	x25519 := b64(make([]byte, 32))
	// A version 1 transfer never fills a version 2 slot: no downgrade.
	if rec := call(mux, "PUT", "/devices/pair/"+p.Slot, `{"sender_public_key":"`+x25519+`","blob":"c2VhbGVk"}`, "wallet:bob"); rec.Code != http.StatusConflict {
		t.Fatalf("v1 into v2: %d %s", rec.Code, rec.Body)
	}
	if rec := call(mux, "PUT", "/devices/pair/"+p.Slot, `{"version":2,"sender_public_key":"`+x25519+`","blob":"c2VhbGVk"}`, "wallet:bob"); rec.Code != http.StatusBadRequest {
		t.Fatalf("v2 with a sender key: %d", rec.Code)
	}
	// Still empty and open for the right transfer.
	if rec := readPairing(mux, p.Slot, p.ReadToken); rec.Code != http.StatusAccepted {
		t.Fatalf("after refused fills: %d", rec.Code)
	}

	rec := call(mux, "POST", "/devices/pair", `{"public_key":"`+x25519+`"}`, "")
	var v1 struct{ Slot, ReadToken string }
	json.Unmarshal(rec.Body.Bytes(), &v1)
	if strings.Contains(rec.Body.String(), "read_token") {
		t.Fatalf("v1 gets no token: %s", rec.Body)
	}
	if rec := call(mux, "PUT", "/devices/pair/"+v1.Slot, `{"version":2,"blob":"c2VhbGVk"}`, "wallet:bob"); rec.Code != http.StatusConflict {
		t.Fatalf("v2 into v1: %d", rec.Code)
	}
	if rec := call(mux, "GET", "/devices/pair/"+v1.Slot+"/key", "", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("v1 slot has no key route: %d", rec.Code)
	}
}

func TestPairingV2KeysAreChecked(t *testing.T) {
	_, _, mux := devicesTestHandler(t)
	for _, body := range []string{
		`{"version":2,"public_key":"` + b64(make([]byte, 32)) + `"}`,
		`{"version":2,"public_key":"` + b64(make([]byte, xwingPublicKeyLen+1)) + `"}`,
		`{"version":3,"public_key":"` + b64(make([]byte, xwingPublicKeyLen)) + `"}`,
		`{"public_key":"` + b64(make([]byte, xwingPublicKeyLen)) + `"}`,
	} {
		if rec := call(mux, "POST", "/devices/pair", body, ""); rec.Code != http.StatusBadRequest {
			t.Fatalf("%s: %d", body[:30], rec.Code)
		}
	}
}

func TestPairingV2ExpiresUnread(t *testing.T) {
	h, _, mux := devicesTestHandler(t)
	p, _ := openV2(t, mux)
	h.devices.mu.Lock()
	h.devices.pairings[p.Slot].expiresAt = time.Now().Add(-time.Second)
	h.devices.mu.Unlock()
	if rec := call(mux, "GET", "/devices/pair/"+p.Slot+"/key", "", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("key after expiry: %d", rec.Code)
	}
	if rec := readPairing(mux, p.Slot, p.ReadToken); rec.Code != http.StatusNotFound {
		t.Fatalf("read after expiry: %d", rec.Code)
	}
	// The next slot opened sweeps it away.
	openV2(t, mux)
	h.devices.mu.Lock()
	_, still := h.devices.pairings[p.Slot]
	h.devices.mu.Unlock()
	if still {
		t.Fatal("an expired slot outlived the sweep")
	}
}
