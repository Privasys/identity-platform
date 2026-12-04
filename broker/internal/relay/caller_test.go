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

// The wallet is shown the address our proxy saw, not one the caller names.
func TestNotifyNamesTheAddressTheProxySaw(t *testing.T) {
	var clientIP string
	expo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var msg struct{ Data map[string]string }
		_ = json.NewDecoder(r.Body).Decode(&msg)
		clientIP = msg.Data["clientIP"]
		_, _ = w.Write([]byte(`{"data":{"status":"ok"}}`))
	}))
	defer expo.Close()
	for _, c := range []struct {
		fwd    []string
		realIP string
		remote string
		want   string
	}{
		{[]string{"203.0.113.7"}, "", "127.0.0.1:1", "203.0.113.7"},
		{[]string{"1.2.3.4, 203.0.113.7"}, "", "127.0.0.1:1", "203.0.113.7"},
		{[]string{"1.2.3.4", "203.0.113.7"}, "", "127.0.0.1:1", "203.0.113.7"},
		{[]string{"1.2.3.4, 2001:DB8::1"}, "", "127.0.0.1:1", "2001:db8::1"},
		{nil, "1.2.3.4", "198.51.100.2:443", "198.51.100.2"},
		{[]string{"a trusted office"}, "", "127.0.0.1:1", ""},
	} {
		r := httptest.NewRequest(http.MethodPost, "/notify", strings.NewReader(`{"pushToken":"ExponentPushToken[x]","sessionId":"s","rpId":"privasys.id"}`))
		r.RemoteAddr = c.remote
		r.Header["X-Forwarded-For"] = c.fwd
		if c.realIP != "" {
			r.Header.Set("X-Real-Ip", c.realIP)
		}
		clientIP = "not sent"
		HandleNotify(httptest.NewRecorder(), r, expo.URL, "")
		if clientIP != c.want {
			t.Errorf("%v, X-Real-IP %q, from %s: the wallet is shown %q, want %q", c.fwd, c.realIP, c.remote, clientIP, c.want)
		}
	}
}
