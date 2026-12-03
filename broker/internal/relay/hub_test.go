// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package relay

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

// A message arrives as it was sent, but for a wallet session token.
func TestMessagesArriveWithoutWalletSessionTokens(t *testing.T) {
	hub := NewHub()
	up := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := up.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		hub.Join("session-1234", r.URL.Query().Get("role"), c)
	}))
	defer srv.Close()
	dial := func(role string) *websocket.Conn {
		c, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(srv.URL, "http")+"?role="+role, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	browser, wallet := dial(RoleBrowser), dial(RoleWallet)
	if _, msg, err := browser.ReadMessage(); err != nil || !strings.Contains(string(msg), "wallet-waiting") {
		t.Fatalf("%s %v", msg, err)
	}
	token := "pws_aB3-_" + strings.Repeat("x", 38)
	inside := `{"type":"auth-result","sessionToken":"eyJ.` + token + `.sig","attributes":{"picture":"` + token + `=="}}`
	for sent, want := range map[string]string{
		inside: inside,
		`{"type":"auth-result","sessionToken":"` + token + `","pushToken":"p","attributes":{"name":"Ann"}}`: `{"type":"auth-result","sessionToken":"done","pushToken":"p","attributes":{"name":"Ann"}}`,
		`{"type":"auth-result","sessionToken":"an enclave's own"}`:                                          `{"type":"auth-result","sessionToken":"an enclave's own"}`,
	} {
		if err := wallet.WriteMessage(websocket.TextMessage, []byte(sent)); err != nil {
			t.Fatal(err)
		}
		_ = browser.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, msg, err := browser.ReadMessage(); err != nil || string(msg) != want {
			t.Errorf("sent %s, got %s (%v)", sent, msg, err)
		}
	}
}
