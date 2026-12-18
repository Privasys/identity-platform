// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package recovery

import (
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func inviteMux(t *testing.T) (*Handler, *http.ServeMux) {
	t.Helper()
	h, _, mux := devicesTestHandler(t)
	mux.HandleFunc("POST /devices/invite", h.HandleOpenInvite)
	mux.HandleFunc("PUT /devices/invite/{invite}", h.HandleFillInvite)
	mux.HandleFunc("GET /devices/invite/{invite}", h.HandleReadInvite)
	mux.HandleFunc("DELETE /devices/invite/{invite}", h.HandleCloseInvite)
	return h, mux
}

type openedInvite struct {
	Invite    string `json:"invite"`
	ReadToken string `json:"read_token"`
}

func openInvite(t *testing.T, mux *http.ServeMux, user string) openedInvite {
	t.Helper()
	rec := call(mux, "POST", "/devices/invite", "", "wallet:"+user)
	var inv openedInvite
	json.Unmarshal(rec.Body.Bytes(), &inv)
	if rec.Code != http.StatusOK || inv.Invite == "" || inv.ReadToken == "" {
		t.Fatalf("open invite: %d %s", rec.Code, rec.Body)
	}
	return inv
}

func withToken(mux *http.ServeMux, method, path, token, bearer string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, nil)
	req.RemoteAddr = "203.0.113.7:4000"
	if token != "" {
		req.Header.Set("X-Pairing-Token", token)
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec
}

// v2Link is the link a new phone's QR code carries for slot p, whose key is key.
func v2Link(t *testing.T, slot, key string, holder bool) string {
	t.Helper()
	pk, err := decodeB64URL(key)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(pk)
	link := "privasys-wallet://pair?v=2&s=" + slot + "&h=" + b64(sum[:])
	if holder {
		k := "B" + strings.Repeat("A", 86)
		link += "&a=" + k + "&r=" + k
	}
	return link
}

func fill(mux *http.ServeMux, invite, link string) *httptest.ResponseRecorder {
	body, _ := json.Marshal(map[string]string{"link": link})
	return call(mux, "PUT", "/devices/invite/"+invite, string(body), "")
}

func TestInviteCarriesTheNewPhonesLinkToTheOldPhoneOnce(t *testing.T) {
	_, mux := inviteMux(t)
	inv := openInvite(t, mux, "bob")
	if rec := withToken(mux, "GET", "/devices/invite/"+inv.Invite, inv.ReadToken, ""); rec.Code != http.StatusAccepted {
		t.Fatalf("waiting: %d", rec.Code)
	}
	p, key := openV2(t, mux)
	link := v2Link(t, p.Slot, key, true)
	if rec := fill(mux, inv.Invite, link); rec.Code != http.StatusOK {
		t.Fatalf("fill: %d %s", rec.Code, rec.Body)
	}
	// First write wins: whoever posts next is refused, and the new phone shows no code.
	p2, key2 := openV2(t, mux)
	if rec := fill(mux, inv.Invite, v2Link(t, p2.Slot, key2, false)); rec.Code != http.StatusConflict {
		t.Fatalf("second fill: %d", rec.Code)
	}
	rec := withToken(mux, "GET", "/devices/invite/"+inv.Invite, inv.ReadToken, "")
	var got struct{ Link string }
	json.Unmarshal(rec.Body.Bytes(), &got)
	if rec.Code != http.StatusOK || got.Link != link {
		t.Fatalf("read: %d %s", rec.Code, rec.Body)
	}
	// Read once: the invite is gone.
	if rec := withToken(mux, "GET", "/devices/invite/"+inv.Invite, inv.ReadToken, ""); rec.Code != http.StatusNotFound {
		t.Fatalf("second read: %d", rec.Code)
	}
}

func TestInviteAnswersAWrongTokenAsIfItDidNotExist(t *testing.T) {
	_, mux := inviteMux(t)
	inv := openInvite(t, mux, "bob")
	p, key := openV2(t, mux)
	fill(mux, inv.Invite, v2Link(t, p.Slot, key, false))
	unknown := withToken(mux, "GET", "/devices/invite/nope", inv.ReadToken, "")
	for _, tok := range []string{"", "wrong", inv.ReadToken + "x"} {
		rec := withToken(mux, "GET", "/devices/invite/"+inv.Invite, tok, "")
		if rec.Code != http.StatusNotFound || rec.Body.String() != unknown.Body.String() {
			t.Fatalf("token %q: %d %s", tok, rec.Code, rec.Body)
		}
	}
	// And those attempts did not close it.
	if rec := withToken(mux, "GET", "/devices/invite/"+inv.Invite, inv.ReadToken, ""); rec.Code != http.StatusOK {
		t.Fatalf("read: %d", rec.Code)
	}
}

func TestInviteTakesOnlyAStrictLinkToAnOpenSlot(t *testing.T) {
	_, mux := inviteMux(t)
	inv := openInvite(t, mux, "bob")
	p, key := openV2(t, mux)
	good := v2Link(t, p.Slot, key, false)
	other := make([]byte, xwingPublicKeyLen)
	bad := []string{
		"",
		"https://pair?v=2&s=" + p.Slot,
		strings.Replace(good, "v=2", "v=1", 1),
		good + "&x=1",
		good + "&s=" + p.Slot,
		good + "&a=" + "B" + strings.Repeat("A", 86), // a without r
		good + "#frag",
		v2Link(t, p.Slot, b64(other), false), // another key's hash
		v2Link(t, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", key, false), // no such slot
		good + "&a=" + strings.Repeat("A", 5000) + "&r=x",
	}
	for _, l := range bad {
		if rec := fill(mux, inv.Invite, l); rec.Code != http.StatusBadRequest {
			t.Fatalf("link %.60q: %d", l, rec.Code)
		}
	}
	if rec := withToken(mux, "GET", "/devices/invite/"+inv.Invite, inv.ReadToken, ""); rec.Code != http.StatusAccepted {
		t.Fatalf("still open: %d", rec.Code)
	}
	if rec := fill(mux, "nope", good); rec.Code != http.StatusNotFound {
		t.Fatalf("unknown invite: %d", rec.Code)
	}
}

func TestOneInvitePerAccountAndClosingDropsIt(t *testing.T) {
	h, mux := inviteMux(t)
	if rec := call(mux, "POST", "/devices/invite", "", ""); rec.Code == http.StatusOK {
		t.Fatal("an invite without a session")
	}
	first := openInvite(t, mux, "bob")
	second := openInvite(t, mux, "bob")
	if rec := withToken(mux, "GET", "/devices/invite/"+first.Invite, first.ReadToken, ""); rec.Code != http.StatusNotFound {
		t.Fatalf("first still open: %d", rec.Code)
	}
	// Another account, or the right account without the token, closes nothing.
	withToken(mux, "DELETE", "/devices/invite/"+second.Invite, second.ReadToken, "wallet:eve")
	withToken(mux, "DELETE", "/devices/invite/"+second.Invite, "", "wallet:bob")
	if rec := withToken(mux, "GET", "/devices/invite/"+second.Invite, second.ReadToken, ""); rec.Code != http.StatusAccepted {
		t.Fatalf("closed by someone else: %d", rec.Code)
	}
	if rec := withToken(mux, "DELETE", "/devices/invite/"+second.Invite, second.ReadToken, "wallet:bob"); rec.Code != http.StatusNoContent {
		t.Fatalf("close: %d", rec.Code)
	}
	if rec := withToken(mux, "GET", "/devices/invite/"+second.Invite, second.ReadToken, ""); rec.Code != http.StatusNotFound {
		t.Fatalf("after close: %d", rec.Code)
	}
	// An expired invite is gone, and so is its account's pointer.
	third := openInvite(t, mux, "bob")
	h.devices.mu.Lock()
	h.devices.invites[third.Invite].expiresAt = time.Now().Add(-time.Second)
	h.devices.sweep(time.Now())
	_, left := h.devices.inviteOf["bob"]
	h.devices.mu.Unlock()
	if left {
		t.Fatal("expired invite still pointed to")
	}
}
