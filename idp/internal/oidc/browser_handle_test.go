// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package oidc

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Privasys/idp/internal/store"
)

// frameSignIn is a sign-in of the frame's own flow that a wallet completed
// as acct-1 and took its site handle for, redeemed by b with its key.
func frameSignIn(t *testing.T, e *idpEnv, b *browser, withProof bool) string {
	t.Helper()
	form := b.code(true)
	var id string
	e.sessions.mu.Lock()
	for k := range e.sessions.sessions {
		if !e.sessions.sessions[k].Authenticated {
			id = k
		}
	}
	e.sessions.mu.Unlock()
	if id == "" {
		t.Fatal("no pending sign-in")
	}
	s, _ := e.sessions.Get(id)
	// The test client registers no origin: state the page as a registered one would be.
	s.Facts.Page = "https://site.example.test"
	code := e.codes.Create(&AuthCode{
		SessionID: id, ClientID: s.ClientID, UserID: "acct-1", Scope: s.Scope,
		CodeChallenge: s.CodeChallenge, CodeChallengeMethod: s.CodeChallengeMethod, FromFrame: s.FromFrame, AuthTime: time.Now(),
	})
	form.Set("code", code)
	if !e.sessions.Complete(id, "acct-1", code) {
		t.Fatal("complete")
	}
	if _, _, ok := e.sessions.mintable(id, "acct-1"); !ok {
		t.Fatal("the wallet's site handle")
	}
	if status, body := b.token(form, withProof); status != http.StatusOK {
		t.Fatalf("token: %d %v", status, body)
	}
	return id
}

// ask posts for a browser handle as b's frame, answering one request for a
// nonce as the frame does. mod changes the request before it is sent.
func (b *browser) ask(h http.HandlerFunc, id string, withProof bool, mod func(*http.Request)) (int, map[string]any) {
	for try := 0; ; try++ {
		body, _ := json.Marshal(map[string]string{"session_id": id})
		r := httptest.NewRequest("POST", testIssuer+"/session/browser-handle", bytes.NewReader(body))
		for k, v := range b.header {
			r.Header.Set(k, v)
		}
		if withProof {
			r.Header.Set("DPoP", b.proof("POST", "/session/browser-handle", nil))
		}
		if mod != nil {
			mod(r)
		}
		rec := httptest.NewRecorder()
		h(rec, r)
		out := map[string]any{}
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		if n := rec.Header().Get("DPoP-Nonce"); n != "" {
			b.nonce = n
		}
		if out["error"] == "use_dpop_nonce" && try == 0 {
			continue
		}
		return rec.Code, out
	}
}

func browserEnv(t *testing.T) (*idpEnv, http.HandlerFunc) {
	t.Helper()
	e := newIDP(t, "record", "")
	e.db.Exec("INSERT OR IGNORE INTO users (user_id) VALUES ('acct-1')")
	e.db.Exec("INSERT OR IGNORE INTO users (user_id) VALUES ('acct-2')")
	return e, HandleBrowserHandle(e.sessions, e.db, e.frames.Verifier)
}

// The frame that redeemed a wallet's sign-in with its key gets one browser
// handle for that identity, and no second one.
func TestTheFrameOfAWalletSignInGetsOneBrowserHandle(t *testing.T) {
	e, h := browserEnv(t)
	b := e.browser()
	id := frameSignIn(t, e, b, true)
	status, out := b.ask(h, id, true, nil)
	handle, _ := out["handle"].(string)
	if status != http.StatusOK || !strings.HasPrefix(handle, store.BrowserHandlePrefix) || len(out) != 1 {
		t.Fatalf("mint: %d %v", status, out)
	}
	if u, ok := e.db.ResolveBrowserHandle(handle); !ok || u != "acct-1" {
		t.Fatalf("the handle names %q %v", u, ok)
	}
	if status, out := b.ask(h, id, true, nil); status != http.StatusNotFound {
		t.Fatalf("a second handle for one sign-in: %d %v", status, out)
	}
}

// Each condition, alone, refuses the handle, and every refusal reads alike.
func TestABrowserHandleIsRefused(t *testing.T) {
	type tc struct {
		name      string
		withProof bool // at the code exchange
		before    func(e *idpEnv, s *AuthSession)
		asker     func(e *idpEnv, b *browser) *browser
		noProof   bool
		mod       func(*http.Request)
	}
	for _, c := range []tc{
		{name: "no proof", withProof: true, noProof: true},
		{name: "another frame's key", withProof: true, asker: func(e *idpEnv, _ *browser) *browser { return e.browser() }},
		{name: "no key recorded at the code exchange", withProof: false},
		{name: "a page of another origin", withProof: true, mod: func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") }},
		{name: "a proof for another path", withProof: true, mod: func(r *http.Request) { r.URL.Path = "/session/browser-handle/replaces" }},
		{name: "a sign-in completed in the browser with a provider", withProof: true, before: func(e *idpEnv, s *AuthSession) { e.sessions.DropNotify(s.SessionID) }},
		{name: "a sign-in whose wallet took no site handle (a passkey in the browser)", withProof: true, before: func(_ *idpEnv, s *AuthSession) { s.handleMinted = false }},
		{name: "a device request", withProof: true, before: func(_ *idpEnv, s *AuthSession) { s.Facts.Device = true }},
		{name: "a sign-in outside the frame's flow", withProof: true, before: func(_ *idpEnv, s *AuthSession) { s.FromFrame = false }},
		{name: "a sign-in with no page", withProof: true, before: func(_ *idpEnv, s *AuthSession) { s.Facts.Page = "" }},
		{name: "a sign-in that is no longer kept", withProof: true, before: func(e *idpEnv, s *AuthSession) {
			s.ExpiresAt = time.Now().Add(-time.Second)
			e.sessions.cleanup()
		}},
		{name: "an unknown sign-in", withProof: true, before: func(_ *idpEnv, s *AuthSession) { s.SessionID = "" }},
	} {
		t.Run(c.name, func(t *testing.T) {
			e, h := browserEnv(t)
			b := e.browser()
			id := frameSignIn(t, e, b, c.withProof)
			s, _ := e.sessions.Get(id)
			if c.before != nil {
				e.sessions.mu.Lock()
				held := s
				e.sessions.mu.Unlock()
				c.before(e, held)
				if held.SessionID == "" {
					id = "nope"
				}
			}
			asker := b
			if c.asker != nil {
				asker = c.asker(e, b)
				asker.nonce = b.nonce
			}
			status, out := asker.ask(h, id, !c.noProof, c.mod)
			if status != http.StatusNotFound || out["handle"] != nil || out["error_description"] != "no sign-in of yours to remember" {
				t.Fatalf("%d %v", status, out)
			}
			var n int
			e.db.QueryRow("SELECT COUNT(*) FROM reach_handles WHERE kind = 'browser'").Scan(&n)
			if n != 0 {
				t.Fatal("a browser handle was made")
			}
		})
	}
}

// A sign-in by an API key has no sign-in session at all, so nothing to name.
func TestNoBrowserHandleWithoutASignInSession(t *testing.T) {
	e, h := browserEnv(t)
	b := e.browser()
	frameSignIn(t, e, b, true)
	if status, out := b.ask(h, b.sid, true, nil); status != http.StatusNotFound {
		t.Fatalf("a session id that is no sign-in: %d %v", status, out)
	}
}

// The kind is the row's, both ways: a site handle is no browser handle and a
// browser handle is no site handle, whatever a caller sends.
func TestEachPathTakesItsOwnKindOnly(t *testing.T) {
	e, _ := browserEnv(t)
	site, _ := e.db.MintReachHandle("acct-1", "privasys-cli", siteA)
	brow, _ := e.db.MintBrowserHandle("acct-1")
	if _, ok := e.db.ResolveBrowserHandle(site); ok {
		t.Fatal("a site handle resolved as a browser handle")
	}
	if _, _, _, ok := e.db.ResolveReachHandle(brow); ok {
		t.Fatal("a browser handle resolved as a site handle")
	}
	// A row of one kind under the other kind's prefix resolves as neither.
	forged := store.BrowserHandlePrefix + "AAAAAAAAAAAAAAAAAAAAAA"
	e.db.Exec("INSERT INTO reach_handles (handle_hash, user_id, client_id, origin, created_at, last_used_at, kind) VALUES (?, 'acct-1', 'privasys-cli', ?, ?, ?, 'site')",
		store.ReachHandleHash(forged), siteA, time.Now().UTC(), time.Now().UTC())
	if _, ok := e.db.ResolveBrowserHandle(forged); ok {
		t.Fatal("a site row resolved by a browser prefix")
	}
	// Forgetting is per kind too.
	e.db.ForgetReachHandle(brow)
	e.db.ForgetBrowserHandle(site)
	if _, ok := e.db.ResolveBrowserHandle(brow); !ok {
		t.Fatal("the site path forgot a browser handle")
	}
	if _, _, _, ok := e.db.ResolveReachHandle(site); !ok {
		t.Fatal("the browser path forgot a site handle")
	}
	// The wallet's "forget every browser" deletes both.
	e.db.ForgetReachHandles("acct-1")
	if _, ok := e.db.ResolveBrowserHandle(brow); ok {
		t.Fatal("a browser handle outlived the wallet's forget")
	}
}

// A browser handle rings a sign-in of any site, for its identity only; a site
// handle still rings its own site only. The card the phone fetches states the
// sign-in's own site, from privasys.id's record of it.
func TestABrowserHandleRingsAnySiteAndTheCardNamesIt(t *testing.T) {
	e, _ := browserEnv(t)
	SetReachStore(e.db)
	t.Cleanup(func() { SetReachStore(nil) })
	ss, r := e.sessions, &rang{}
	brow, _ := e.db.MintBrowserHandle("acct-1")
	site, _ := e.db.MintReachHandle("acct-1", "privasys-cli", siteA)
	notifyH := HandleNotify(ss, e.db, r.ringer())

	const originA = "https://shop-a.example"
	ss.Create(&AuthSession{
		SessionID: "first-visit", ClientID: "origin:" + originA, CreatedAt: time.Now(), ExpiresAt: time.Now().Add(5 * time.Minute),
		Facts: RequestFacts{Page: originA},
	})
	// The site handle of another site rings nothing here.
	notify(t, notifyH, "first-visit", site)
	time.Sleep(50 * time.Millisecond)
	if r.count() != 0 {
		t.Fatal("a site handle rang another site")
	}
	notify(t, notifyH, "first-visit", brow)
	waitRing(t, r)
	if got := r.calls[0]; got != "acct-1 first-visit" {
		t.Fatalf("rang %q", got)
	}
	// Only the notified identity completes it.
	if err := ss.MayComplete("first-visit", "acct-2"); err == nil {
		t.Fatal("another identity completed a notified sign-in")
	}

	// The card: a phone of acct-1 fetches the request and reads site A.
	ss.Create(&AuthSession{
		SessionID: "card", ClientID: "origin:" + originA, CreatedAt: time.Now(), ExpiresAt: time.Now().Add(5 * time.Minute),
		Facts: RequestFacts{Page: originA},
	})
	r2 := &rang{}
	notify(t, HandleNotify(ss, e.db, r2.ringer()), "card", brow)
	waitRing(t, r2)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	if err := e.db.UpsertDevicePushTarget("acct-1", "tag-1", phone, "", ""); err != nil {
		t.Fatal(err)
	}
	if err := e.db.SetPushBinding("acct-1", phone, base64.RawURLEncoding.EncodeToString(pub), true); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("GET", RequestPath+"?session_id=card", nil)
	proofHeaders(req, priv, phone, "card", time.Now())
	rec := httptest.NewRecorder()
	HandleSessionRequest(e.reg, ss)(rec, req)
	var card struct {
		ClientID   string `json:"client_id"`
		Page       string `json:"page"`
		OriginSite struct {
			Host string `json:"host"`
		} `json:"origin_site"`
	}
	json.Unmarshal(rec.Body.Bytes(), &card)
	if rec.Code != http.StatusOK || card.OriginSite.Host != "shop-a.example" || !strings.Contains(rec.Body.String(), originA) {
		t.Fatalf("card: %d %s", rec.Code, rec.Body.String())
	}
}

// A browser handle rings less often than a site handle may.
func TestABrowserHandleRingsAFewTimesOnly(t *testing.T) {
	e, _ := browserEnv(t)
	brow, _ := e.db.MintBrowserHandle("acct-1")
	r := &rang{}
	ring := r.ringer()
	r.done = make(chan struct{}, 64)
	h := HandleNotify(e.sessions, e.db, ring)
	for i := 0; i < notifyPerBrowserHandle+3; i++ {
		id := "s" + string(rune('a'+i))
		pendingAt(e.sessions, id, siteA)
		notify(t, h, id, brow)
	}
	time.Sleep(100 * time.Millisecond)
	if notifyPerBrowserHandle >= notifyPerHandle {
		t.Fatal("a browser handle must ring less than a site handle")
	}
	if got := r.count(); got != notifyPerBrowserHandle {
		t.Fatalf("rang %d times, want %d", got, notifyPerBrowserHandle)
	}
}

// Replaces names only what the caller sent and what is the same identity's,
// forgets only the browser handles it names, and takes 16 values at most.
func TestReplacesNamesOnlyTheSameIdentitysValues(t *testing.T) {
	e, _ := browserEnv(t)
	h := HandleBrowserHandleReplaces(e.db)
	post := func(body any) (int, map[string][]string) {
		j, _ := json.Marshal(body)
		rec := httptest.NewRecorder()
		h(rec, httptest.NewRequest("POST", "/session/browser-handle/replaces", bytes.NewReader(j)))
		out := map[string][]string{}
		json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}
	mine, _ := e.db.MintBrowserHandle("acct-1")
	older, _ := e.db.MintBrowserHandle("acct-1")
	unlisted, _ := e.db.MintBrowserHandle("acct-1")
	theirs, _ := e.db.MintBrowserHandle("acct-2")
	site, _ := e.db.MintReachHandle("acct-1", "privasys-cli", siteA)
	e.db.UpsertDevicePushTarget("acct-1", "tag-1", "ExponentPushToken[mine]", "", "")
	e.db.UpsertDevicePushTarget("acct-2", "tag-2", "ExponentPushToken[theirs]", "", "")

	status, out := post(map[string]any{"handle": mine,
		"handles": []string{mine, older, theirs, site, "prb1.unknown"},
		"tokens":  []string{"ExponentPushToken[mine]", "ExponentPushToken[theirs]", "ExponentPushToken[nobody]"}})
	if status != http.StatusOK || len(out["handles"]) != 1 || out["handles"][0] != older ||
		len(out["tokens"]) != 1 || out["tokens"][0] != "ExponentPushToken[mine]" {
		t.Fatalf("replaces: %d %v", status, out)
	}
	for name, hd := range map[string]string{"the asking handle": mine, "one it did not name": unlisted, "another identity's": theirs} {
		if _, ok := e.db.ResolveBrowserHandle(hd); !ok {
			t.Errorf("%s was forgotten", name)
		}
	}
	if _, ok := e.db.ResolveBrowserHandle(older); ok {
		t.Error("the replaced handle still resolves")
	}
	if _, _, _, ok := e.db.ResolveReachHandle(site); !ok {
		t.Error("a site handle was forgotten")
	}
	// A site handle, or an unknown one, asks nothing.
	for _, asker := range []string{site, "prb1.unknown"} {
		if status, out := post(map[string]any{"handle": asker, "handles": []string{unlisted}, "tokens": []string{"ExponentPushToken[mine]"}}); status != http.StatusOK || len(out["handles"])+len(out["tokens"]) != 0 {
			t.Errorf("asked with %q: %d %v", asker, status, out)
		}
	}
	// More than 16 values is refused.
	many := make([]string, replacesMax+1)
	if status, _ := post(map[string]any{"handle": mine, "tokens": many}); status != http.StatusBadRequest {
		t.Errorf("17 values: %d", status)
	}
	// And a handle asks a few times only.
	for i := 0; i < replacesPerHandle; i++ {
		post(map[string]any{"handle": mine})
	}
	if _, out := post(map[string]any{"handle": mine, "tokens": []string{"ExponentPushToken[mine]"}}); len(out["tokens"]) != 0 {
		t.Error("the per-handle limit did not hold")
	}
}
