// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package social

import (
	"encoding/json"
	"flag"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Privasys/idp/internal/oidc"
)

var update = flag.Bool("update", false, "write the fixture the frame's browser test runs")

func releaseSecret(t *testing.T, page string) string {
	t.Helper()
	m := regexp.MustCompile(`"secret":"([^"]+)"`).FindStringSubmatch(page)
	if m == nil {
		t.Fatalf("no secret on the callback page: %s", page)
	}
	return m[1]
}

// A provider's answer completes a sign-in only when the frame that opened the
// window presents the secret the callback page gave it.
func TestProviderSignInWaitsForItsFrame(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			json.NewEncoder(w).Encode(map[string]string{"access_token": "tok"})
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"sub": "g1"})
	}))
	defer up.Close()
	providers := NewProviders()
	providers.Register(&Provider{Name: "google", ClientID: "id", AuthURL: up.URL + "/auth", TokenURL: up.URL + "/token", UserInfoURL: up.URL + "/me"})
	sessions, codes := oidc.NewSessionStore(), oidc.NewCodeStore()
	sessions.Create(&oidc.AuthSession{SessionID: "s1", ClientID: "c1", RedirectURI: "/", ExpiresAt: time.Now().Add(time.Minute)})
	h := NewHandler(providers, codes, sessions, "https://idp.example")

	round := func() string {
		t.Helper()
		rec := httptest.NewRecorder()
		h.HandleRedirect(rec, httptest.NewRequest("GET", "/auth/social?provider=google&session_id=s1", nil))
		loc, _ := url.Parse(rec.Header().Get("Location"))
		rec = httptest.NewRecorder()
		h.HandleCallback(rec, httptest.NewRequest("GET", "/auth/social/callback?code=x&state="+loc.Query().Get("state"), nil))
		csp := regexp.MustCompile("script-src 'nonce-([^']+)'").FindStringSubmatch(rec.Header().Get("Content-Security-Policy"))
		if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("Referrer-Policy") != "no-referrer" ||
			csp == nil || strings.Count(rec.Body.String(), "<script") != 1 || !strings.Contains(rec.Body.String(), `<script nonce="`+csp[1]+`">`) {
			t.Fatalf("callback: %d %v", rec.Code, rec.Header())
		}
		return releaseSecret(t, rec.Body.String())
	}
	code := func() string {
		t.Helper()
		rec := httptest.NewRecorder()
		oidc.HandleSessionStatus(sessions)(rec, httptest.NewRequest("GET", "/session/status?session_id=s1", nil))
		status := rec.Body.String()
		rec = httptest.NewRecorder()
		oidc.HandleSessionComplete(codes, sessions)(rec, httptest.NewRequest("POST", "/session/complete", strings.NewReader(`{"session_id":"s1"}`)))
		var out struct{ Code string }
		json.Unmarshal(rec.Body.Bytes(), &out)
		if strings.Contains(status, `"authenticated":true`) != (out.Code != "") {
			t.Errorf("status %s, but complete gave %q", status, out.Code)
		}
		return out.Code
	}
	release := func(body string) int {
		rec := httptest.NewRecorder()
		oidc.HandleRelease(sessions)(rec, httptest.NewRequest("POST", oidc.ReleasePath, strings.NewReader(body)))
		return rec.Code
	}

	first, second := round(), round()
	if c := code(); c != "" {
		t.Fatal("the answer was given out before its frame released it")
	}
	for name, body := range map[string]string{
		"no secret":           `{"session_id":"s1"}`,
		"another secret":      `{"session_id":"s1","secret":"x"}`,
		"an earlier answer's": `{"session_id":"s1","secret":"` + first + `"}`,
		"another sign-in":     `{"session_id":"s2","secret":"` + second + `"}`,
		"not JSON":            `x`,
	} {
		if got := release(body); got != http.StatusNotFound {
			t.Errorf("%s: %d, want 404", name, got)
		}
	}
	if c := code(); c != "" {
		t.Fatal("a refused release completed the sign-in")
	}
	good := `{"session_id":"s1","secret":"` + second + `"}`
	if got := release(good); got != http.StatusNoContent {
		t.Fatalf("release: %d", got)
	}
	// The provider's attributes stand: the page adds none.
	rec := httptest.NewRecorder()
	oidc.HandleSessionComplete(codes, sessions)(rec, httptest.NewRequest("POST", "/session/complete",
		strings.NewReader(`{"session_id":"s1","attributes":{"email":"other@example.com"}}`)))
	ac, ok := codes.Consume(code())
	if ok && ac.Attributes["email"] != "" {
		t.Errorf("the page changed an attribute: %v", ac.Attributes)
	}
	if !ok || ac.UserID != "google:g1" {
		t.Fatalf("released code: %+v %v", ac, ok)
	}
	// Asked again, after a lost answer: still yes; another secret, still no.
	if got := release(good); got != http.StatusNoContent {
		t.Errorf("the same secret again: %d", got)
	}
	if got := release(`{"session_id":"s1","secret":"` + first + `"}`); got != http.StatusNotFound {
		t.Errorf("another secret once completed: %d", got)
	}
}

func TestReleaseScriptIsTheFixture(t *testing.T) {
	const path = "../../../sdk/test/vectors/provider-callback.js"
	got := releaseScript("SESSION", "SECRET") + "\n"
	if *update {
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil || strings.ReplaceAll(string(want), "\r\n", "\n") != got {
		t.Fatalf("%s differs from the callback page's script (%v): run go test ./internal/social -run Fixture -update", path, err)
	}
}
