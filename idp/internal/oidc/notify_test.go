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
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	siteA = "https://a.example"
	siteB = "https://b.example"
	alice = "user-alice"
	bob   = "user-bob"
	phone = "ExponentPushToken[alice-phone]"
)

// fakeReach is the database for notification sign-ins.
type fakeReach struct {
	mu      sync.Mutex
	handles map[string][3]string // handle -> (user, client, origin)
	binds   map[string]string    // user + "|" + token -> bind key
}

func newFakeReach() *fakeReach {
	return &fakeReach{handles: map[string][3]string{}, binds: map[string]string{}}
}

func (f *fakeReach) MintReachHandle(userID, clientID, origin string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	h := "prh1.h" + strconv.Itoa(len(f.handles))
	f.handles[h] = [3]string{userID, clientID, origin}
	return h, nil
}

func (f *fakeReach) ResolveReachHandle(h string) (string, string, string, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	v, ok := f.handles[h]
	return v[0], v[1], v[2], ok
}

func (f *fakeReach) ForgetReachHandle(h string) { f.mu.Lock(); delete(f.handles, h); f.mu.Unlock() }

func (f *fakeReach) ForgetReachHandles(userID string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for h, v := range f.handles {
		if v[0] == userID {
			delete(f.handles, h)
		}
	}
}

// The fake keeps site handles only: browser handles are tested on the real
// database (browser_handle_test.go).
func (f *fakeReach) MintBrowserHandle(string) (string, error)   { return "", nil }
func (f *fakeReach) ResolveBrowserHandle(string) (string, bool) { return "", false }
func (f *fakeReach) ForgetBrowserHandle(string)                 {}
func (f *fakeReach) ReplacedBy(string, []string, []string) ([]string, []string) {
	return nil, nil
}

func (f *fakeReach) PushBinding(userID, token string) (string, bool) {
	k, ok := f.binds[userID+"|"+token]
	return k, ok
}

// rang records the ringer's calls.
type rang struct {
	mu    sync.Mutex
	calls []string // user + " " + ref
	done  chan struct{}
}

func (r *rang) ringer() SignInRinger {
	r.done = make(chan struct{}, 16)
	return func(userID, ref string, exp time.Time) {
		r.mu.Lock()
		r.calls = append(r.calls, userID+" "+ref)
		r.mu.Unlock()
		r.done <- struct{}{}
	}
}

func (r *rang) count() int { r.mu.Lock(); defer r.mu.Unlock(); return len(r.calls) }

func pendingAt(ss *SessionStore, id, origin string) {
	ss.Create(&AuthSession{
		SessionID: id, ClientID: "privasys-cli", CreatedAt: time.Now(), ExpiresAt: time.Now().Add(5 * time.Minute),
		Facts: RequestFacts{Page: origin},
	})
}

func notify(t *testing.T, h http.HandlerFunc, sid, handle string) map[string]any {
	t.Helper()
	body, _ := json.Marshal(map[string]any{"session_id": sid, "handle": handle, "relay": map[string]string{"brokerUrl": "wss://relay.example", "sessionId": "r1"}})
	rec := httptest.NewRecorder()
	h(rec, httptest.NewRequest("POST", "/session/notify", bytes.NewReader(body)))
	if rec.Code != http.StatusOK {
		t.Fatalf("notify: %d %s", rec.Code, rec.Body.String())
	}
	var out map[string]any
	json.Unmarshal(rec.Body.Bytes(), &out)
	if len(out) != 1 || out["ok"] != true {
		t.Fatalf("notify answer: %v", out)
	}
	return out
}

func waitRing(t *testing.T, r *rang) {
	t.Helper()
	select {
	case <-r.done:
	case <-time.After(2 * time.Second):
		t.Fatal("no ring")
	}
}

// Condition 1: a handle made for site A rings nothing for a sign-in at site B,
// and the answer is the same as for one that rang.
func TestNotifyHandleIsBoundToItsSite(t *testing.T) {
	ss, reach, r := NewSessionStore(), newFakeReach(), &rang{}
	h := HandleNotify(ss, reach, r.ringer())
	handleA, _ := reach.MintReachHandle(alice, "privasys-cli", siteA)

	pendingAt(ss, "sid-b", siteB)
	notify(t, h, "sid-b", handleA)
	if _, _, ok := ss.notified("sid-b"); ok || r.count() != 0 {
		t.Fatalf("a site A handle rang a site B sign-in (%d rings)", r.count())
	}

	pendingAt(ss, "sid-a", siteA)
	notify(t, h, "sid-a", handleA)
	waitRing(t, r)
	if r.count() != 1 || r.calls[0] != alice+" sid-a" {
		t.Fatalf("site A: %v", r.calls)
	}

	// An unknown handle and a sign-in with no page: the same answer, no ring.
	notify(t, h, "sid-a", "prh1.unknown")
	pendingAt(ss, "sid-none", "")
	notify(t, h, "sid-none", handleA)
	if r.count() != 1 {
		t.Fatalf("rang %d times", r.count())
	}
}

// One ring and one resend, no sooner than notifyResendAfter.
func TestNotifyResend(t *testing.T) {
	ss, reach, r := NewSessionStore(), newFakeReach(), &rang{}
	h := HandleNotify(ss, reach, r.ringer())
	handle, _ := reach.MintReachHandle(alice, "privasys-cli", siteA)
	pendingAt(ss, "sid", siteA)
	notify(t, h, "sid", handle)
	waitRing(t, r)
	notify(t, h, "sid", handle)
	if r.count() != 1 {
		t.Fatalf("an early resend rang (%d)", r.count())
	}
	ss.mu.Lock()
	ss.sessions["sid"].notify.lastRing = time.Now().Add(-time.Minute)
	ss.mu.Unlock()
	notify(t, h, "sid", handle)
	waitRing(t, r)
	ss.mu.Lock()
	ss.sessions["sid"].notify.lastRing = time.Now().Add(-time.Minute)
	ss.mu.Unlock()
	notify(t, h, "sid", handle)
	if r.count() != 2 {
		t.Fatalf("rang %d times, want 2", r.count())
	}
	// Another identity's handle on the same sign-in rings nothing.
	bobs, _ := reach.MintReachHandle(bob, "privasys-cli", siteA)
	notify(t, h, "sid", bobs)
	if r.count() != 2 {
		t.Fatalf("another identity rang: %d", r.count())
	}
}

func proofHeaders(req *http.Request, priv ed25519.PrivateKey, token, ref string, at time.Time) {
	sig := ed25519.Sign(priv, requestProofText(token, ref, at.Unix()))
	req.Header.Set("X-Privasys-Push-Token", token)
	req.Header.Set("X-Privasys-Push-Proof", strconv.FormatInt(at.Unix(), 10)+"."+base64.RawURLEncoding.EncodeToString(sig))
}

// Condition 2: only a phone of the notified identity reads the request; the
// sealed reference alone is not enough.
func TestNotifiedRequestOnlyForTheNotifiedIdentity(t *testing.T) {
	reg, _, _ := newDeviceTestEnv(t)
	ss, reach, r := NewSessionStore(), newFakeReach(), &rang{}
	SetReachStore(reach)
	t.Cleanup(func() { SetReachStore(nil) })
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	reach.binds[alice+"|"+phone] = base64.RawURLEncoding.EncodeToString(pub)
	// The same phone also holds bob: its bob row is bound too.
	reach.binds[bob+"|"+phone] = base64.RawURLEncoding.EncodeToString(pub)
	handle, _ := reach.MintReachHandle(alice, "privasys-cli", siteA)
	pendingAt(ss, "sid", siteA)
	notify(t, HandleNotify(ss, reach, r.ringer()), "sid", handle)
	waitRing(t, r)
	get := func(mod func(*http.Request)) *httptest.ResponseRecorder {
		req := httptest.NewRequest("GET", RequestPath+"?session_id=sid", nil)
		if mod != nil {
			mod(req)
		}
		rec := httptest.NewRecorder()
		HandleSessionRequest(reg, ss)(rec, req)
		return rec
	}
	_, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
	for name, mod := range map[string]func(*http.Request){
		"no proof":                nil,
		"another phone's key":     func(q *http.Request) { proofHeaders(q, otherPriv, phone, "sid", time.Now()) },
		"another phone's token":   func(q *http.Request) { proofHeaders(q, priv, "ExponentPushToken[other]", "sid", time.Now()) },
		"a proof for another ref": func(q *http.Request) { proofHeaders(q, priv, phone, "sid-other", time.Now()) },
		"an old proof":            func(q *http.Request) { proofHeaders(q, priv, phone, "sid", time.Now().Add(-10*time.Minute)) },
	} {
		if rec := get(mod); rec.Code != http.StatusNotFound {
			t.Errorf("%s: %d %s", name, rec.Code, rec.Body.String())
		}
	}
	// Bob's phone row is no target of this sign-in: alice was notified.
	delete(reach.binds, alice+"|"+phone)
	if rec := get(func(q *http.Request) { proofHeaders(q, priv, phone, "sid", time.Now()) }); rec.Code != http.StatusNotFound {
		t.Fatalf("a phone registered to another identity only: %d", rec.Code)
	}
	reach.binds[alice+"|"+phone] = base64.RawURLEncoding.EncodeToString(pub)

	rec := get(func(q *http.Request) { proofHeaders(q, priv, phone, "sid", time.Now()) })
	if rec.Code != http.StatusOK {
		t.Fatalf("alice's phone: %d %s", rec.Code, rec.Body.String())
	}
	var out struct {
		Relay map[string]string `json:"relay"`
	}
	json.Unmarshal(rec.Body.Bytes(), &out)
	if out.Relay["brokerUrl"] != "wss://relay.example" || strings.Contains(rec.Body.String(), "\"match\"") {
		t.Fatalf("request: %s", rec.Body.String())
	}
	// A sign-in nobody was notified for reads as before, with no proof.
	pendingAt(ss, "sid-qr", siteA)
	if rec := get(func(q *http.Request) { q.URL.RawQuery = "session_id=sid-qr" }); rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "\"relay\"") {
		t.Fatalf("QR sign-in: %d %s", rec.Code, rec.Body.String())
	}
}

// Nothing is issued to another identity than the one notified, which ends the
// sign-in; the notified identity passes.
func TestMayComplete(t *testing.T) {
	ss := NewSessionStore()
	pendingAt(ss, "sid", siteA)
	ss.ring("sid", reached{userID: alice, clientID: "privasys-cli", origin: siteA}, nil, time.Now())
	if ss.MayComplete("sid", bob) == nil {
		t.Fatal("another identity passed")
	}
	if _, ok := ss.Get("sid"); ok {
		t.Fatal("the sign-in lives on after another identity")
	}
	pendingAt(ss, "sid2", siteA)
	ss.ring("sid2", reached{userID: alice, clientID: "privasys-cli", origin: siteA}, nil, time.Now())
	if err := ss.MayComplete("sid2", alice); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := ss.notified("sid2"); ok {
		t.Fatal("the notification outlived its answer")
	}
	// Not notified: passes as before.
	pendingAt(ss, "sid-qr", siteA)
	if ss.MayComplete("sid-qr", bob) != nil {
		t.Fatal("a QR sign-in")
	}
}

// A handle is minted only for a sign-in the same identity completed, once,
// bound to that sign-in's origin.
func TestReachHandleMint(t *testing.T) {
	ss, reach := NewSessionStore(), newFakeReach()
	entry := func(tok string) (string, string, bool) {
		switch tok {
		case "alice":
			return alice, "cred", true
		case "bob":
			return bob, "cred", true
		}
		return "", "", false
	}
	h := HandleReachHandle(ss, reach, entry)
	mint := func(tok, sid string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("POST", "/wallet/reach-handle", strings.NewReader(`{"session_id":"`+sid+`"}`))
		if tok != "" {
			req.Header.Set("Authorization", "Bearer wallet:"+tok)
		}
		rec := httptest.NewRecorder()
		h(rec, req)
		return rec
	}
	pendingAt(ss, "sid", siteA)
	if rec := mint("alice", "sid"); rec.Code != http.StatusNotFound {
		t.Fatalf("before completion: %d", rec.Code)
	}
	ss.Complete("sid", alice, "code")
	if rec := mint("", "sid"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("no session: %d", rec.Code)
	}
	if rec := mint("bob", "sid"); rec.Code != http.StatusNotFound {
		t.Fatalf("another identity: %d", rec.Code)
	}
	rec := mint("alice", "sid")
	var out map[string]string
	json.Unmarshal(rec.Body.Bytes(), &out)
	user, client, origin, ok := reach.ResolveReachHandle(out["handle"])
	if rec.Code != http.StatusOK || !ok || user != alice || client != "privasys-cli" || origin != siteA {
		t.Fatalf("mint: %d %s", rec.Code, rec.Body.String())
	}
	if rec := mint("alice", "sid"); rec.Code != http.StatusNotFound {
		t.Fatalf("a second handle from one sign-in: %d", rec.Code)
	}
}

func TestValidRelay(t *testing.T) {
	if !validRelay(nil) || !validRelay(map[string]string{"brokerUrl": "wss://r", "sessionId": "x"}) {
		t.Fatal("refused a plain relay")
	}
	big := map[string]string{}
	for i := 0; i < 30; i++ {
		big["k"+strconv.Itoa(i)] = "v"
	}
	for name, m := range map[string]map[string]string{
		"bad key":     {"bad key": "v"},
		"long value":  {"k": strings.Repeat("a", maxRelayValue+1)},
		"many fields": big,
	} {
		if validRelay(m) {
			t.Errorf("%s: accepted", name)
		}
	}
}

// Security's amendment 1: a handle is bound to its client too. A sign-in of
// another client stating the same origin (privasys.id's own, say) rings nothing.
func TestNotifyHandleIsBoundToItsClient(t *testing.T) {
	ss, reach, r := NewSessionStore(), newFakeReach(), &rang{}
	h := HandleNotify(ss, reach, r.ringer())
	handle, _ := reach.MintReachHandle(alice, "privasys-cli", "https://privasys.id")
	ss.Create(&AuthSession{
		SessionID: "sid-other", ClientID: "another-client", CreatedAt: time.Now(), ExpiresAt: time.Now().Add(5 * time.Minute),
		Facts: RequestFacts{Page: "https://privasys.id"},
	})
	notify(t, h, "sid-other", handle)
	if _, _, ok := ss.notified("sid-other"); ok || r.count() != 0 {
		t.Fatalf("another client's sign-in rang (%d)", r.count())
	}
}

// The answer to a notify call is the same whatever the handle.
func TestNotifyAnswerTellsNothingAboutTheHandle(t *testing.T) {
	ss, reach, r := NewSessionStore(), newFakeReach(), &rang{}
	h := HandleNotify(ss, reach, r.ringer())
	good, _ := reach.MintReachHandle(alice, "privasys-cli", siteA)
	pendingAt(ss, "sid", siteA)
	body := func(handle, sid string) string {
		b, _ := json.Marshal(map[string]any{"session_id": sid, "handle": handle, "relay": map[string]string{}})
		rec := httptest.NewRecorder()
		h(rec, httptest.NewRequest("POST", "/session/notify", bytes.NewReader(b)))
		return strconv.Itoa(rec.Code) + rec.Body.String()
	}
	valid := body(good, "sid")
	waitRing(t, r)
	for _, other := range []string{body("prh1.bad", "sid"), body("prh1.bad", "sid-unknown"), body(good, "sid-unknown")} {
		if other != valid {
			t.Fatalf("answers differ: %q %q", valid, other)
		}
	}
}

// Security's amendment 3: a notified sign-in completes through no path until
// MayComplete passed for the notified identity.
func TestNotifiedSignInCompletesOnlyThroughMayComplete(t *testing.T) {
	ss := NewSessionStore()
	pendingAt(ss, "sid", siteA)
	ss.ring("sid", reached{userID: alice, clientID: "privasys-cli", origin: siteA}, nil, time.Now())
	if ss.CompleteIfPending("sid", alice, "c1") || ss.Complete("sid", alice, "c2") {
		t.Fatal("completed without MayComplete")
	}
	if s, _ := ss.Get("sid"); s.Authenticated || s.AuthCode != "" {
		t.Fatal("the sign-in is marked")
	}
	if err := ss.MayComplete("sid", alice); err != nil {
		t.Fatal(err)
	}
	if !ss.CompleteIfPending("sid", alice, "c3") {
		t.Fatal("MayComplete passed and the sign-in still does not complete")
	}
	// A provider sign-in in the browser ends the notification, when its frame
	// releases it and not before.
	pendingAt(ss, "sid-social", siteA)
	ss.ring("sid-social", reached{userID: alice, clientID: "privasys-cli", origin: siteA}, nil, time.Now())
	secret, ok := ss.Hold("sid-social", "provider:someone", "c4")
	if s, _ := ss.Get("sid-social"); !ok || s.notify == nil || s.Authenticated {
		t.Fatal("a held answer changed the sign-in")
	}
	if !ss.Release("sid-social", secret) {
		t.Fatal("a provider sign-in after a notification")
	}
	if s, _ := ss.Get("sid-social"); s.notify != nil || !s.inBrowser || s.UserID != "provider:someone" || s.AuthCode != "c4" {
		t.Fatalf("released: %+v", s)
	}
	if _, ok := ss.Hold("sid-social", "provider:other", "c5"); ok {
		t.Fatal("an answer held on a completed sign-in")
	}
}
