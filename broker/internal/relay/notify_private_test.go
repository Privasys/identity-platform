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

// A push passes through Expo and then Apple or Google unsealed. It carries
// nothing about the person or their browser, and its visible text names no
// app: the name comes from the request, which nobody checked.
func TestThePushCarriesNoCallerDetailsAndNamesNoApp(t *testing.T) {
	var sent map[string]interface{}
	expo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sent = nil
		_ = json.NewDecoder(r.Body).Decode(&sent)
		_, _ = w.Write([]byte(`{"data":{"status":"ok"}}`))
	}))
	defer expo.Close()

	for _, c := range []struct {
		extra, title, body string
	}{
		{``, "Sign-in request", "Open Privasys Wallet to review this sign-in."},
		{`,"mode":"voucher-only","appHost":"app.example"`, "Approval request", "Open Privasys Wallet to review this request."},
	} {
		body := `{"pushToken":"ExponentPushToken[x]","sessionId":"s","rpId":"privasys.id","origin":"https://site.example","appName":"Your Bank: urgent"` + c.extra + `}`
		req := httptest.NewRequest(http.MethodPost, "/notify", strings.NewReader(body))
		req.Header.Set("X-Forwarded-For", "203.0.113.7")
		req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0) Chrome/131")
		rec := httptest.NewRecorder()
		HandleNotify(rec, req, expo.URL, "")
		if rec.Code != http.StatusOK || sent == nil {
			t.Fatalf("%q: status %d, pushed %v", c.extra, rec.Code, sent != nil)
		}
		data, _ := sent["data"].(map[string]interface{})
		for _, k := range []string{"clientIP", "userAgent", "appName"} {
			if _, ok := data[k]; ok {
				t.Errorf("%q: push data carries %s", c.extra, k)
			}
		}
		raw, _ := json.Marshal(sent)
		for _, leak := range []string{"203.0.113.7", "Mozilla", "Chrome", "Your Bank"} {
			if strings.Contains(string(raw), leak) {
				t.Errorf("%q: the push carries %q: %s", c.extra, leak, raw)
			}
		}
		if sent["title"] != c.title || sent["body"] != c.body {
			t.Errorf("%q: title %q body %q", c.extra, sent["title"], sent["body"])
		}
	}
}
