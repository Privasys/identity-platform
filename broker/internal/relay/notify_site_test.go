// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package relay

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A voucher-only request names the page that asks (site) and may ask the
// consent to spend (spend); both reach the wallet as push data strings. A
// site that is not an https origin, or a spend outside a voucher-only request
// or out of range, is refused and nothing is pushed.
func TestNotifyCarriesTheSiteAndTheSpendingConsent(t *testing.T) {
	var sent map[string]interface{}
	expo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sent = nil
		json.NewDecoder(r.Body).Decode(&sent)
		w.Write([]byte(`{"data":{"status":"ok"}}`))
	}))
	defer expo.Close()
	notify := func(extra string) *httptest.ResponseRecorder {
		body := `{"pushToken":"ExponentPushToken[x]","sessionId":"s","rpId":"privasys.id","mode":"voucher-only","appHost":"app.example"` + extra + `}`
		rec := httptest.NewRecorder()
		HandleNotify(rec, httptest.NewRequest(http.MethodPost, "/notify", strings.NewReader(body)), expo.URL, "")
		return rec
	}

	if rec := notify(`,"site":"https://Drive.Privasys.org","spend":{"cap":5000000}`); rec.Code != http.StatusOK {
		t.Fatalf("status %d %s", rec.Code, rec.Body)
	}
	data, _ := sent["data"].(map[string]interface{})
	if data["site"] != "https://drive.privasys.org" || data["spend"] != `{"cap":5000000}` || data["type"] != "voucher-request" {
		t.Fatalf("data %v", data)
	}

	if rec := notify(`,"spend":{}`); rec.Code != http.StatusOK {
		t.Fatalf("spend {}: status %d", rec.Code)
	}
	data, _ = sent["data"].(map[string]interface{})
	if data["spend"] != `{}` {
		t.Fatalf("spend {}: %v", data["spend"])
	}
	if rec := notify(""); rec.Code != http.StatusOK {
		t.Fatal("plain voucher-only")
	}
	data, _ = sent["data"].(map[string]interface{})
	if _, ok := data["site"]; ok {
		t.Fatalf("site without one: %v", data)
	}
	if _, ok := data["spend"]; ok {
		t.Fatalf("spend without one: %v", data)
	}

	for _, bad := range []string{
		`,"site":"http://drive.privasys.org"`, `,"site":"https://drive.privasys.org/x"`, `,"site":"https://u:p@drive.privasys.org"`,
		`,"site":"https://drive.privasys.org?x=1"`, `,"site":"javascript:alert(1)"`, `,"site":"` + strings.Repeat("a", 201) + `"`,
		`,"spend":{"cap":0}`, `,"spend":{"cap":-1}`, `,"spend":{"cap":1000000000001}`, `,"spend":{"cap":"5"}`, `,"spend":"5"`,
	} {
		sent = nil
		if rec := notify(bad); rec.Code != http.StatusBadRequest || sent != nil {
			t.Errorf("%s: status %d, pushed %v", bad, rec.Code, sent != nil)
		}
	}

	// A sign-in request carries no spend of this kind.
	sent = nil
	body := `{"pushToken":"ExponentPushToken[x]","sessionId":"s","rpId":"privasys.id","spend":{"cap":5}}`
	rec := httptest.NewRecorder()
	HandleNotify(rec, httptest.NewRequest(http.MethodPost, "/notify", strings.NewReader(body)), expo.URL, "")
	if rec.Code != http.StatusBadRequest || sent != nil {
		t.Fatalf("spend on a sign-in: %d", rec.Code)
	}
}
