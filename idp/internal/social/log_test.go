// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package social

import (
	"bytes"
	"encoding/json"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Privasys/idp/internal/oidc"
)

// A provider sign-in is logged by the start of its account and session ids.
func TestSignInLogShortensIDs(t *testing.T) {
	const account, session = "directory-id-of-ada", "session-0123456789"
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			json.NewEncoder(w).Encode(map[string]string{"access_token": "tok"})
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"sub": account, "email": "ada@example.com", "email_verified": true})
	}))
	defer upstream.Close()
	var out bytes.Buffer
	log.SetOutput(&out)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })

	providers := NewProviders()
	providers.Register(&Provider{Name: "google", ClientID: "id", ClientSecret: "s", AuthURL: upstream.URL + "/auth",
		TokenURL: upstream.URL + "/token", UserInfoURL: upstream.URL + "/google"})
	sessions, codes := oidc.NewSessionStore(), oidc.NewCodeStore()
	sessions.Create(&oidc.AuthSession{SessionID: session, ClientID: "c1", ExpiresAt: time.Now().Add(time.Minute)})
	h := NewHandler(providers, codes, sessions, "https://idp.example")
	// The second sign-in is refused: the session is complete by then.
	var states []string
	for range 2 {
		rec := httptest.NewRecorder()
		h.HandleRedirect(rec, httptest.NewRequest("GET", "/auth/social?provider=google&session_id="+session, nil))
		loc, _ := url.Parse(rec.Header().Get("Location"))
		states = append(states, loc.Query().Get("state"))
	}
	for _, state := range states {
		rec := httptest.NewRecorder()
		h.HandleCallback(rec, httptest.NewRequest("GET", "/auth/social/callback?code=x&state="+state, nil))
		if rec.Code == http.StatusOK {
			sessions.Release(session, releaseSecret(t, rec.Body.String()))
		}
	}

	for _, want := range []string{"authenticated user director… (session session-…", "session session-… is already signed in"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("no %q in the log: %s", want, out.String())
		}
	}
	for _, no := range []string{account, session, "ada@example.com"} {
		if strings.Contains(out.String(), no) {
			t.Errorf("the log has %q: %s", no, out.String())
		}
	}
}
