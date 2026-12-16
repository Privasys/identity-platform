// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package oidc

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Privasys/idp/internal/f5/f5test"
	"github.com/Privasys/idp/internal/f5/holders"
	"github.com/Privasys/idp/internal/f5/present"
	"github.com/Privasys/idp/internal/store"
)

// f5Rig: two accounts (alice, bob), each with a wallet session opened by the
// passkey that completed their own sign-in.
type f5Rig struct {
	t   *testing.T
	v   *f5test.Verifier
	ss  *SessionStore
	hs  *holders.Store
	h   http.HandlerFunc
	ses map[string][2]string // bearer -> (user, credential)
}

func newF5Rig(t *testing.T) *f5Rig {
	t.Helper()
	v := f5test.New(t)
	cfg, err := present.Load(v.Issuer(), v.JWKS(), v.Pins())
	if err != nil {
		t.Fatal(err)
	}
	db, err := store.Open(filepath.Join(t.TempDir(), "idp.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	hs, err := holders.New(db.DB)
	if err != nil {
		t.Fatal(err)
	}
	SetF5(&F5{Config: cfg, Holders: hs})
	t.Cleanup(func() { SetF5(nil) })
	r := &f5Rig{t: t, v: v, ss: &SessionStore{sessions: map[string]*AuthSession{}}, hs: hs,
		ses: map[string][2]string{
			"pws_alice":  {"alice", "cred-alice"},
			"pws_alice2": {"alice", "cred-alice-other-phone"},
			"pws_bob":    {"bob", "cred-bob"},
		}}
	entry := func(tok string) (string, string, bool) {
		e, ok := r.ses[tok]
		return e[0], e[1], ok
	}
	tagOf := func(user, cred string) string { return "tag-" + cred + "-0123456789" }
	r.h = HandlePresentation(r.ss, entry, tagOf)
	return r
}

// signIn makes a sign-in for client asking for email, completed by user's
// passkey cred with f5=1. It returns the session (and its nonce).
func (r *f5Rig) signIn(id, client, user, cred string) *AuthSession {
	s := &AuthSession{SessionID: id, ClientID: client, ExpiresAt: time.Now().Add(5 * time.Minute)}
	s.F5 = newF5Request([]string{"email", "name"})
	if s.F5 == nil {
		r.t.Fatal("no presentation request")
	}
	r.ss.Create(s)
	if !r.ss.ArmF5(id, cred) {
		r.t.Fatal("not armed")
	}
	r.ss.Complete(id, user, "code-"+id)
	return s
}

func (r *f5Rig) post(bearer string, body any) int {
	b, _ := json.Marshal(body)
	req := httptest.NewRequest("POST", "/session/presentation", strings.NewReader(string(b)))
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer wallet:"+bearer)
	}
	w := httptest.NewRecorder()
	r.h(w, req)
	return w.Code
}

func vpBody(session string, raw []byte) map[string]any {
	return map[string]any{"session_id": session, "vp_token": map[string][]json.RawMessage{CredentialQueryID: {raw}}}
}

func (r *f5Rig) present(c *f5test.Credential, h *f5test.Holder, s *AuthSession) []byte {
	return f5test.Present(r.t, c, h, []string{"email"}, f5test.KB{Aud: s.ClientID, Nonce: s.F5.Nonce, Iat: time.Now()})
}

func (r *f5Rig) registered(tp string) bool {
	_, err := r.hs.Accept(holders.Key{Thumbprint: tp, UserID: "probe", ClientID: "probe", JWK: "{}", DeviceTag: "t"}, "")
	return err != nil // taken by someone already
}

func TestPresentationAcceptedAndDeliveredOnce(t *testing.T) {
	r := newF5Rig(t)
	s := r.signIn("s1", "app-1", "alice", "cred-alice")
	h := f5test.MLHolder(t)
	c := r.v.Issue(h, map[string]string{"email": "a@example.org"})
	raw := r.present(c, h, s)
	if code := r.post("pws_alice", vpBody("s1", raw)); code != 200 {
		t.Fatalf("presentation: %d", code)
	}
	vp, values, ok := r.ss.takeF5(context.Background(), "s1", time.Second)
	if !ok || string(vp) != string(raw) {
		t.Fatalf("delivery: ok=%v", ok)
	}
	// The disclosed value is what the sign-in verified (verified.go).
	if len(values) != 1 || values["email"] != "a@example.org" {
		t.Fatalf("disclosed values: %v", values)
	}
	if vp2, _, ok := r.ss.takeF5(context.Background(), "s1", time.Second); !ok || vp2 != nil {
		t.Fatal("the presentation was kept after delivery")
	}
	// Reuse of the nonce: a second presentation on the same sign-in.
	if code := r.post("pws_alice", vpBody("s1", raw)); code != http.StatusForbidden {
		t.Fatalf("second presentation: %d", code)
	}
}

func TestAnotherTransactionsNonceRegistersNothing(t *testing.T) {
	r := newF5Rig(t)
	s1 := r.signIn("s1", "app-1", "alice", "cred-alice")
	s2 := r.signIn("s2", "app-1", "alice", "cred-alice")
	h := f5test.ECHolder(t)
	c := r.v.Issue(h, map[string]string{"email": "a@example.org"})
	// A valid KB-JWT, but for s1's nonce, presented into s2.
	if code := r.post("pws_alice", vpBody("s2", r.present(c, h, s1))); code != http.StatusForbidden {
		t.Fatalf("another transaction's nonce: %d", code)
	}
	if r.registered(h.Thumbprint()) {
		t.Fatal("a refused presentation registered its key")
	}
	if _, _, ok := r.ss.takeF5(context.Background(), "s2", 100*time.Millisecond); ok {
		t.Fatal("a refused sign-in yields tokens")
	}
	_ = s2
}

func TestLendingRefused(t *testing.T) {
	r := newF5Rig(t)
	h := f5test.ECHolder(t)
	c := r.v.Issue(h, map[string]string{"email": "a@example.org"})
	// Alice uses her credential once: her key is registered to her.
	sa := r.signIn("sa", "app-1", "alice", "cred-alice")
	if code := r.post("pws_alice", vpBody("sa", r.present(c, h, sa))); code != 200 {
		t.Fatalf("alice: %d", code)
	}
	// X's credential on X's phone presented into Y's sign-in (alice's phone
	// signs for bob's sign-in, posted on bob's session): the key is alice's.
	sb := r.signIn("sb", "app-1", "bob", "cred-bob")
	if code := r.post("pws_bob", vpBody("sb", r.present(c, h, sb))); code != http.StatusForbidden {
		t.Fatalf("a key registered to another account: %d", code)
	}
	// A presentation on another account's session: alice's session posting
	// into bob's sign-in.
	sb2 := r.signIn("sb2", "app-1", "bob", "cred-bob")
	h2 := f5test.ECHolder(t)
	c2 := r.v.Issue(h2, map[string]string{"email": "b@example.org"})
	if code := r.post("pws_alice", vpBody("sb2", r.present(c2, h2, sb2))); code != http.StatusForbidden {
		t.Fatalf("another account's session: %d", code)
	}
	// Another passkey of the same account (not the one that completed this
	// sign-in) cannot post into it either.
	sa2 := r.signIn("sa2", "app-1", "alice", "cred-alice")
	if code := r.post("pws_alice2", vpBody("sa2", r.present(c, h, sa2))); code != http.StatusForbidden {
		t.Fatalf("another passkey's session: %d", code)
	}
}

func TestNoneAndUnarmed(t *testing.T) {
	r := newF5Rig(t)
	r.signIn("s1", "app-1", "alice", "cred-alice")
	if code := r.post("pws_alice", map[string]any{"session_id": "s1", "none": true}); code != 200 {
		t.Fatalf("none: %d", code)
	}
	if vp, _, ok := r.ss.takeF5(context.Background(), "s1", time.Second); !ok || vp != nil {
		t.Fatal("none must give tokens without a presentation")
	}
	// Never arrives: no tokens.
	r.signIn("s2", "app-1", "alice", "cred-alice")
	if _, _, ok := r.ss.takeF5(context.Background(), "s2", 200*time.Millisecond); ok {
		t.Fatal("a sign-in whose presentation never arrived yields tokens")
	}
	if !r.ss.f5Pending("s2") {
		t.Fatal("the status poll must still say pending")
	}
	// A wallet that did not arm (no f5=1) is not held, and cannot present.
	s := &AuthSession{SessionID: "s3", ClientID: "app-1", ExpiresAt: time.Now().Add(time.Minute)}
	s.F5 = newF5Request([]string{"email"})
	r.ss.Create(s)
	r.ss.Complete("s3", "alice", "code-s3")
	if r.ss.f5Pending("s3") {
		t.Fatal("an unarmed sign-in is held")
	}
	if code := r.post("pws_alice", map[string]any{"session_id": "s3", "none": true}); code != http.StatusForbidden {
		t.Fatalf("an unarmed sign-in took a presentation: %d", code)
	}
}

func TestReplaceRemovesTheOldKey(t *testing.T) {
	r := newF5Rig(t)
	h1, h2 := f5test.ECHolder(t), f5test.ECHolder(t)
	c1 := r.v.Issue(h1, map[string]string{"email": "a@example.org"})
	c2 := r.v.Issue(h2, map[string]string{"email": "a@example.org"})
	s1 := r.signIn("s1", "app-1", "alice", "cred-alice")
	r.post("pws_alice", vpBody("s1", r.present(c1, h1, s1)))
	s2 := r.signIn("s2", "app-1", "alice", "cred-alice")
	body := vpBody("s2", r.present(c2, h2, s2))
	body["replaces"] = h1.Thumbprint()
	if code := r.post("pws_alice", body); code != 200 {
		t.Fatalf("replace: %d", code)
	}
	// The replaced key is refused from then on: that is its revocation.
	s3 := r.signIn("s3", "app-1", "alice", "cred-alice")
	if code := r.post("pws_alice", vpBody("s3", r.present(c1, h1, s3))); code != http.StatusForbidden {
		t.Fatalf("the replaced key was accepted: %d", code)
	}
}

func TestDormantMakesNoRequest(t *testing.T) {
	SetF5(nil)
	if newF5Request([]string{"email"}) != nil {
		t.Fatal("a dormant path made a presentation request")
	}
}

func TestPresentationRequestShape(t *testing.T) {
	r := newF5Rig(t)
	s := r.signIn("s1", "app-1", "alice", "cred-alice")
	pr := presentationRequest(s)
	b, _ := json.Marshal(pr)
	for _, want := range []string{`"client_id":"app-1"`, `"nonce":"` + s.F5.Nonce + `"`, `"id":"verified-attributes"`, `"format":"dc+sd-jwt"`, `"path":["email"]`, `"vct_values":["https://vct.privasys.org/verified-attributes/v1"]`} {
		if !strings.Contains(string(b), want) {
			t.Errorf("missing %s in %s", want, b)
		}
	}
}

func TestTokenResponseCarriesThePresentationOnce(t *testing.T) {
	r := newF5Rig(t)
	reg, db, iss := newDeviceTestEnv(t)
	if _, err := db.Exec("INSERT OR IGNORE INTO users (user_id) VALUES (?)", "alice"); err != nil {
		t.Fatal(err)
	}
	codes := NewCodeStore()
	tokenHandler := HandleToken(reg, codes, NewDeviceStore(), r.ss, iss, db, nil, nil)
	s := r.signIn("s1", "privasys-cli", "alice", "cred-alice")
	mint := func() string {
		return codes.Create(&AuthCode{ClientID: "privasys-cli", UserID: "alice", Scope: "openid", SessionID: "s1",
			F5Session: "s1", CodeChallenge: testPKCEChallenge, CodeChallengeMethod: "S256", AuthTime: time.Now()})
	}
	redeem := func(code string) (int, map[string]interface{}) {
		return postForm(t, tokenHandler, "/token", url.Values{
			"grant_type": {"authorization_code"}, "code": {code},
			"client_id": {"privasys-cli"}, "code_verifier": {testPKCEVerifier},
		})
	}
	h := f5test.ECHolder(t)
	c := r.v.Issue(h, map[string]string{"email": "a@example.org"})
	raw := r.present(c, h, s)
	code := mint()
	// The presentation arrives while the token request waits.
	go func() {
		time.Sleep(300 * time.Millisecond)
		r.post("pws_alice", vpBody("s1", raw))
	}()
	status, body := redeem(code)
	if status != 200 {
		t.Fatalf("token: %d %v", status, body)
	}
	vp, _ := body["vp_token"].(map[string]interface{})
	if arr, _ := vp[CredentialQueryID].([]interface{}); vp == nil || len(arr) != 1 {
		t.Fatalf("no vp_token in %v", body)
	}
	for _, k := range []string{"id_token", "access_token"} {
		tok, _ := body[k].(string)
		if strings.Contains(tok, ".") && strings.Contains(string(mustB64Payload(t, tok)), "kb_jwt") {
			t.Fatalf("the presentation leaked into the %s", k)
		}
	}
	// A second code for the same sign-in gets no copy.
	if status, body := redeem(mint()); status != 200 || body["vp_token"] != nil {
		t.Fatalf("second redemption: %d vp=%v", status, body["vp_token"] != nil)
	}
}

func TestTokenRefusedWithoutThePresentation(t *testing.T) {
	r := newF5Rig(t)
	reg, db, iss := newDeviceTestEnv(t)
	db.Exec("INSERT OR IGNORE INTO users (user_id) VALUES (?)", "alice")
	codes := NewCodeStore()
	tokenHandler := HandleToken(reg, codes, NewDeviceStore(), r.ss, iss, db, nil, nil)
	r.signIn("s1", "privasys-cli", "alice", "cred-alice")
	r.post("pws_alice", vpBody("s1", []byte(`{"payload":"x","signatures":[]}`))) // refused
	code := codes.Create(&AuthCode{ClientID: "privasys-cli", UserID: "alice", Scope: "openid", SessionID: "s1",
		F5Session: "s1", CodeChallenge: testPKCEChallenge, CodeChallengeMethod: "S256", AuthTime: time.Now()})
	status, _ := postForm(t, tokenHandler, "/token", url.Values{
		"grant_type": {"authorization_code"}, "code": {code},
		"client_id": {"privasys-cli"}, "code_verifier": {testPKCEVerifier},
	})
	if status != http.StatusBadRequest {
		t.Fatalf("a refused presentation gave tokens: %d", status)
	}
}

func mustB64Payload(t *testing.T, jwt string) []byte {
	parts := strings.Split(jwt, ".")
	b, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// OpenID4VP 1.0: vp_token maps the query id to an array of presentations;
// a bare object, an empty array or two presentations are refused.
func TestVPTokenIsAnArrayOfOne(t *testing.T) {
	r := newF5Rig(t)
	h := f5test.ECHolder(t)
	c := r.v.Issue(h, map[string]string{"email": "a@example.org"})
	for i, shape := range []func(raw []byte) any{
		func(raw []byte) any { return json.RawMessage(raw) },
		func(raw []byte) any { return []json.RawMessage{} },
		func(raw []byte) any { return []json.RawMessage{raw, raw} },
	} {
		id := fmt.Sprintf("s%d", i)
		s := r.signIn(id, "app-1", "alice", "cred-alice")
		body := map[string]any{"session_id": id, "vp_token": map[string]any{CredentialQueryID: shape(r.present(c, h, s))}}
		if code := r.post("pws_alice", body); code != http.StatusForbidden {
			t.Errorf("shape %d accepted: %d", i, code)
		}
	}
}

func TestRemoveThisDevicesHolderKeys(t *testing.T) {
	r := newF5Rig(t)
	tagOf := func(user, cred string) string {
		if cred == "cred-untagged" {
			return ""
		}
		return "tag-" + cred + "-0123456789"
	}
	h := HandleRemoveDeviceHolderKeys(r.hs, func(tok string) (string, string, bool) {
		if tok == "pws_untagged" {
			return "alice", "cred-untagged", true
		}
		e, ok := r.ses[tok]
		return e[0], e[1], ok
	}, tagOf)
	del := func(bearer string) (int, string) {
		req := httptest.NewRequest("DELETE", "/wallet/holder-keys/device", nil)
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer wallet:"+bearer)
		}
		w := httptest.NewRecorder()
		h(w, req)
		return w.Code, strings.TrimSpace(w.Body.String())
	}
	// Alice registers a key from each of her phones, Bob one from his.
	h1, h2, hb := f5test.ECHolder(t), f5test.ECHolder(t), f5test.ECHolder(t)
	c1 := r.v.Issue(h1, map[string]string{"email": "a@example.org"})
	c2 := r.v.Issue(h2, map[string]string{"email": "a@example.org"})
	cb := r.v.Issue(hb, map[string]string{"email": "b@example.org"})
	s1 := r.signIn("s1", "app-1", "alice", "cred-alice")
	r.post("pws_alice", vpBody("s1", r.present(c1, h1, s1)))
	s2 := r.signIn("s2", "app-2", "alice", "cred-alice-other-phone")
	r.post("pws_alice2", vpBody("s2", r.present(c2, h2, s2)))
	sb := r.signIn("sb", "app-1", "bob", "cred-bob")
	r.post("pws_bob", vpBody("sb", r.present(cb, hb, sb)))

	if code, _ := del(""); code != http.StatusUnauthorized {
		t.Fatalf("no session: %d", code)
	}
	if code, _ := del("pws_untagged"); code != http.StatusConflict {
		t.Fatalf("a passkey with no device: %d", code)
	}
	if code, body := del("pws_alice"); code != 200 || body != `{"removed":1}` {
		t.Fatalf("remove: %d %s", code, body)
	}
	if code, body := del("pws_alice"); code != 200 || body != `{"removed":0}` {
		t.Fatalf("again: %d %s", code, body)
	}
	// The removed key never comes back; the other phone's key still works.
	s3 := r.signIn("s3", "app-1", "alice", "cred-alice")
	if code := r.post("pws_alice", vpBody("s3", r.present(c1, h1, s3))); code != http.StatusForbidden {
		t.Fatalf("a removed key was accepted: %d", code)
	}
	s4 := r.signIn("s4", "app-2", "alice", "cred-alice-other-phone")
	if code := r.post("pws_alice2", vpBody("s4", r.present(c2, h2, s4))); code != 200 {
		t.Fatalf("the other phone's key: %d", code)
	}
}

func TestReplacesMustBeThisAccountsLiveKeyForThisApp(t *testing.T) {
	r := newF5Rig(t)
	ha, hb, hn := f5test.ECHolder(t), f5test.ECHolder(t), f5test.ECHolder(t)
	ca := r.v.Issue(ha, map[string]string{"email": "a@example.org"})
	cb := r.v.Issue(hb, map[string]string{"email": "b@example.org"})
	cn := r.v.Issue(hn, map[string]string{"email": "a@example.org"})
	sa := r.signIn("sa", "app-1", "alice", "cred-alice")
	r.post("pws_alice", vpBody("sa", r.present(ca, ha, sa)))
	sb := r.signIn("sb", "app-1", "bob", "cred-bob")
	r.post("pws_bob", vpBody("sb", r.present(cb, hb, sb)))
	for name, replaces := range map[string]string{
		"bob's key":   hb.Thumbprint(),
		"no such key": "AAAA",
		"another app": "", // set below
	} {
		app := "app-1"
		if name == "another app" {
			app, replaces = "app-2", ha.Thumbprint()
		}
		s := r.signIn("x-"+name, app, "alice", "cred-alice")
		body := vpBody("x-"+name, r.present(cn, hn, s))
		body["replaces"] = replaces
		if code := r.post("pws_alice", body); code != http.StatusForbidden {
			t.Errorf("%s: %d", name, code)
		}
	}
	if r.registered(hn.Thumbprint()) {
		t.Fatal("a refused replace registered the new key")
	}
}
