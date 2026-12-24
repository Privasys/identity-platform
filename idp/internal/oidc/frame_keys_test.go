// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package oidc

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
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

	"github.com/golang-jwt/jwt/v5"

	"github.com/Privasys/idp/internal/clients"
	"github.com/Privasys/idp/internal/framekey"
	idpsessions "github.com/Privasys/idp/internal/sessions"
	"github.com/Privasys/idp/internal/store"
	"github.com/Privasys/idp/internal/tokens"
)

// idpEnv is the identity provider's sign-in, token and voucher routes.
type idpEnv struct {
	reg      *clients.Registry
	t        *testing.T
	mux      *http.ServeMux
	db       *store.DB
	iss      *tokens.Issuer
	codes    *CodeStore
	sessions *SessionStore
	sess     *idpsessions.Store
	frames   *FrameKeys
}

func newIDP(t *testing.T, mode, legacyUntil string) *idpEnv {
	t.Helper()
	reg, db, iss := newDeviceTestEnv(t)
	if _, err := iss.UseVoucherKey(filepath.Join(t.TempDir(), "voucher.pem"), false); err != nil {
		t.Fatal(err)
	}
	sess, err := idpsessions.New(db)
	if err != nil {
		t.Fatal(err)
	}
	iss.SetAccountResolver(sess.ActiveAccount)
	sess.SetWalletSessionResolver(func(string) (string, bool) { return "acct-1", true })
	verifier := framekey.New(testIssuer, iss.DeriveSecret("frame-nonce/v1"))
	frames, err := NewFrameKeys(verifier, mode, legacyUntil)
	if err != nil {
		t.Fatal(err)
	}
	sess.SetSectorResolver(reg.SectorOf)
	sess.SetAppsResolver(reg.AppIDsOf)
	sess.SetOriginResolver(func(clientID, origin string) (string, bool) {
		norm := clients.NormaliseOrigin(origin)
		c, err := reg.Get(clientID)
		return norm, norm != "" && err == nil && c.AcceptsOrigin(norm)
	})
	e := &idpEnv{t: t, reg: reg, mux: http.NewServeMux(), db: db, iss: iss, codes: NewCodeStore(), sessions: NewSessionStore(), sess: sess, frames: frames}
	e.mux.HandleFunc("GET /authorize", HandleAuthorize(reg, e.sessions, testIssuer, nil, nil))
	e.mux.HandleFunc("POST /token", HandleToken(reg, e.codes, NewDeviceStore(), e.sessions, iss, db, sess, frames))
	e.mux.HandleFunc("GET /sessions/{sid}/encauth", sess.HandleGetEncAuth(iss))
	e.mux.HandleFunc("POST /sessions/{sid}/encauth/use", sess.HandleUseEncAuth(iss, verifier))
	return e
}

func (e *idpEnv) do(r *http.Request) (int, map[string]any, http.Header) {
	rec := httptest.NewRecorder()
	e.mux.ServeHTTP(rec, r)
	out := map[string]any{}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out, rec.Header()
}

// browser is one browser's sign-in frame: its key and its sign-in.
type browser struct {
	e       *idpEnv
	key     *ecdsa.PrivateKey
	nonce   string
	header  map[string]string // what the browser says of the request
	access  string
	refresh string
	sid     string
}

func (e *idpEnv) browser() *browser {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		e.t.Fatal(err)
	}
	return &browser{e: e, key: k, header: map[string]string{"Sec-Fetch-Site": "same-origin"}}
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func hash(b []byte) string { h := sha256.Sum256(b); return b64(h[:]) }

func (b *browser) proof(method, path string, extra map[string]any) string {
	part := func(v any) string { j, _ := json.Marshal(v); return b64(j) }
	claims := map[string]any{"htm": method, "htu": testIssuer + path, "jti": rand.Text(), "nonce": b.nonce}
	for k, v := range extra {
		claims[k] = v
	}
	in := part(map[string]any{"typ": "dpop+jwt", "alg": "ES256", "jwk": map[string]string{"kty": "EC", "crv": "P-256",
		"x": b64(b.key.X.FillBytes(make([]byte, 32))), "y": b64(b.key.Y.FillBytes(make([]byte, 32)))}}) + "." + part(claims)
	d := sha256.Sum256([]byte(in))
	r, s, _ := ecdsa.Sign(rand.Reader, b.key, d[:])
	return in + "." + b64(append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...))
}

// token posts to /token, with a proof unless the frame is an old one, and
// answers the request for a nonce as the frame does: once.
func (b *browser) token(form url.Values, withProof bool) (int, map[string]any) {
	for try := 0; ; try++ {
		r := httptest.NewRequest("POST", testIssuer+"/token", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		for k, v := range b.header {
			r.Header.Set(k, v)
		}
		if withProof {
			r.Header.Set("DPoP", b.proof("POST", "/token", nil))
		}
		code, body, h := b.e.do(r)
		if n := h.Get("DPoP-Nonce"); n != "" {
			b.nonce = n
		}
		if body["error"] == "use_dpop_nonce" && try == 0 {
			continue
		}
		if code == http.StatusOK {
			b.access = body["access_token"].(string)
			b.refresh, _ = body["refresh_token"].(string)
			b.sid, _ = claimsOf(b.e.t, b.access)["sid"].(string)
		}
		return code, body
	}
}

// code runs a sign-in to its authorization code. With frame, it is the
// frame's own flow; otherwise a redirect flow of the same client.
func (b *browser) code(frame bool) url.Values { return b.codeFor(frame, "openid offline_access") }

func (b *browser) codeFor(frame bool, scope string) url.Values {
	q := url.Values{"client_id": {"privasys-cli"}, "response_type": {"code"}, "scope": {scope}, "code_challenge": {testPKCEChallenge}}
	redirect := "http://127.0.0.1/callback"
	if frame {
		q.Set("parent_origin", "https://site.example.test")
	}
	r := httptest.NewRequest("GET", testIssuer+"/authorize?"+q.Encode(), nil)
	for k, v := range b.header {
		r.Header.Set(k, v)
	}
	status, body, _ := b.e.do(r)
	if status != http.StatusOK {
		b.e.t.Fatalf("authorize: %d %v", status, body)
	}
	s, _ := b.e.sessions.Get(body["session_id"].(string))
	if !frame {
		s.RedirectURI = redirect
	}
	form := url.Values{"grant_type": {"authorization_code"}, "client_id": {"privasys-cli"}, "code_verifier": {testPKCEVerifier}}
	if !frame {
		form.Set("redirect_uri", redirect)
	}
	form.Set("code", b.e.codes.Create(&AuthCode{
		ClientID: s.ClientID, RedirectURI: s.RedirectURI, UserID: "acct-1", Scope: s.Scope,
		CodeChallenge: s.CodeChallenge, CodeChallengeMethod: s.CodeChallengeMethod, FromFrame: s.FromFrame, AuthTime: time.Now(),
	}))
	return form
}

func (b *browser) refreshForm() url.Values {
	return url.Values{"grant_type": {"refresh_token"}, "client_id": {"privasys-cli"}, "refresh_token": {b.refresh}}
}

func (b *browser) mustToken(form url.Values, withProof bool) {
	b.e.t.Helper()
	if code, body := b.token(form, withProof); code != http.StatusOK {
		b.e.t.Fatalf("token: %d %v", code, body)
	}
}

// voucher stores one for the session, as the wallet does.
func (b *browser) voucher() []byte {
	payload := []byte("the voucher of " + b.sid)
	env, _ := json.Marshal(idpsessions.Envelope{V: 1, Payload: b64(payload), HwSig: "aa", IdpSig: "bb"})
	if _, err := b.e.db.Exec(`INSERT OR REPLACE INTO session_encauth (sid, app_id, host, blob) VALUES (?, ?, 'app.example', ?)`, b.sid, make([]byte, 32), env); err != nil {
		b.e.t.Fatal(err)
	}
	return payload
}

type useOpts struct {
	sid, bearer, proof, host string
	noProof                  bool
	claims                   map[string]any
	sdkPub                   []byte
	// v is the voucher version asked for; 0 sends none.
	v int
	// origin is the page the frame serves; empty sends none.
	origin string
}

func (b *browser) use(o useOpts) (int, map[string]any) {
	if o.sid == "" {
		o.sid = b.sid
	}
	if o.bearer == "" {
		o.bearer = b.access
	}
	if o.host == "" {
		o.host = "app.example"
	}
	if o.sdkPub == nil {
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		o.sdkPub, _ = k.PublicKey.Bytes()
	}
	path := "/sessions/" + o.sid + "/encauth/use"
	req := map[string]any{"host": o.host, "sdk_pub": b64(o.sdkPub)}
	if o.v != 0 {
		req["v"] = o.v
	}
	if o.origin != "" {
		req["origin"] = o.origin
	}
	body, _ := json.Marshal(req)
	for try := 0; ; try++ {
		r := httptest.NewRequest("POST", testIssuer+path, strings.NewReader(string(body)))
		r.Header.Set("Authorization", "Bearer "+o.bearer)
		for k, v := range b.header {
			r.Header.Set(k, v)
		}
		claims := map[string]any{"ath": hash([]byte(o.bearer)), "spk": hash(o.sdkPub)}
		for k, v := range o.claims {
			claims[k] = v
		}
		proof := o.proof
		if proof == "" {
			proof = b.proof("POST", path, claims)
		}
		if !o.noProof {
			r.Header.Set("DPoP", proof)
		}
		code, out, h := b.e.do(r)
		if n := h.Get("DPoP-Nonce"); n != "" {
			b.nonce = n
		}
		if out["error"] == "use_dpop_nonce" && try == 0 {
			continue
		}
		return code, out
	}
}

func (b *browser) frameKeys() int {
	var n int
	if err := b.e.db.QueryRow(`SELECT COUNT(*) FROM session_frame_keys WHERE sid = ?`, b.sid).Scan(&n); err != nil {
		b.e.t.Fatal(err)
	}
	return n
}

func TestTheFrameUsesAVoucherWithAStatementForItsSDKKey(t *testing.T) {
	for _, mode := range []string{"record", "tie"} {
		e := newIDP(t, mode, "")
		b := e.browser()
		b.mustToken(b.code(true), true)
		payload := b.voucher()
		sdk, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		sdkPub, _ := sdk.PublicKey.Bytes()
		code, out := b.use(useOpts{sdkPub: sdkPub})
		if code != http.StatusOK || out["payload"] != b64(payload) || out["idp_sig"] != "bb" {
			t.Fatalf("%s: %d %v", mode, code, out)
		}
		claims := jwt.MapClaims{}
		if _, _, err := jwt.NewParser().ParseUnverified(out["bind"].(string), claims); err != nil {
			t.Fatal(err)
		}
		if claims["sid"] != b.sid || claims["vch"] != hash(payload) || claims["spk"] != hash(sdkPub) {
			t.Fatalf("%s: the statement says %v", mode, claims)
		}
		// After a refresh too, with the new access token.
		b.mustToken(b.refreshForm(), true)
		if code, out := b.use(useOpts{}); code != http.StatusOK {
			t.Fatalf("%s: after a refresh: %d %v", mode, code, out)
		}
		// The statement is stored nowhere and is no bearer.
		if _, err := e.iss.VerifyPlatformAccessToken(out["bind"].(string)); err == nil {
			t.Fatal("the statement is a bearer")
		}
	}
}

// The statement says which site opened the session: the client always, and
// the page the frame serves when it names one the client registered. Any
// other page is refused, never stated without.
func TestTheStatementNamesTheSiteThatOpenedTheSession(t *testing.T) {
	e := newIDP(t, "record", "")
	b := e.browser()
	b.mustToken(b.code(true), true)
	b.voucher()
	c, err := e.reg.Get("privasys-cli")
	if err != nil {
		t.Fatal(err)
	}
	registered := clients.NormaliseOrigin(c.RedirectURIs[0])
	code, out := b.use(useOpts{origin: registered + "/"})
	if code != http.StatusOK {
		t.Fatalf("a registered origin: %d %v", code, out)
	}
	claims := jwt.MapClaims{}
	if _, _, err := jwt.NewParser().ParseUnverified(out["bind"].(string), claims); err != nil {
		t.Fatal(err)
	}
	if claims["cid"] != "privasys-cli" || claims["org"] != registered {
		t.Fatalf("the statement says %v", claims)
	}
	for _, other := range []string{"https://evil.example", "not an origin", "http://" + strings.TrimPrefix(registered, "https://")} {
		if code, out := b.use(useOpts{origin: other}); code != http.StatusForbidden || out["error"] != "origin_not_registered" {
			t.Fatalf("%q: %d %v", other, code, out)
		}
	}
	// An older frame names no page: the client only.
	code, out = b.use(useOpts{})
	if code != http.StatusOK {
		t.Fatalf("no origin: %d %v", code, out)
	}
	claims = jwt.MapClaims{}
	_, _, _ = jwt.NewParser().ParseUnverified(out["bind"].(string), claims)
	if _, has := claims["org"]; has || claims["cid"] != "privasys-cli" {
		t.Fatalf("no origin: %v", claims)
	}
}

// A frame of wire v3 asks for the voucher v2 with its X-Wing key, and the
// statement binds that key's hash. Each version takes only its own key.
func TestTheFrameUsesAVoucherV2WithItsXWingKey(t *testing.T) {
	e := newIDP(t, "tie", "")
	b := e.browser()
	b.mustToken(b.code(true), true)
	b.voucher()
	xwing := make([]byte, idpsessions.XWingPublicKeyLen)
	_, _ = rand.Read(xwing)

	// No voucher v2 yet: none is made up from the version 1 one.
	if code, out := b.use(useOpts{v: 2, sdkPub: xwing}); code != http.StatusNotFound {
		t.Fatalf("no voucher v2: %d %v", code, out)
	}
	payload := []byte("the voucher v2 of " + b.sid)
	env, _ := json.Marshal(idpsessions.EnvelopeV2{V: 2, Payload: b64(payload),
		HolderSigs: []idpsessions.VoucherSig{{Alg: "ES256-P256", Kid: "k", Sig: "aa"}},
		IdPSigs:    []idpsessions.VoucherSig{{Alg: "ES256-P256", Kid: "i", Sig: "bb"}}})
	if _, err := e.db.Exec(`INSERT INTO session_encauth_v2 (sid, workload_digest, host, blob) VALUES (?, ?, 'app.example', ?)`, b.sid, make([]byte, 32), env); err != nil {
		t.Fatal(err)
	}
	code, out := b.use(useOpts{v: 2, sdkPub: xwing})
	if code != http.StatusOK || out["v"] != float64(2) || out["payload"] != b64(payload) || out["idp_sigs"] == nil {
		t.Fatalf("voucher v2: %d %v", code, out)
	}
	claims := jwt.MapClaims{}
	if _, _, err := jwt.NewParser().ParseUnverified(out["bind"].(string), claims); err != nil {
		t.Fatal(err)
	}
	if claims["vch"] != hash(payload) || claims["spk"] != hash(xwing) {
		t.Fatalf("the statement says %v", claims)
	}
	// The version 1 voucher is still the one without v.
	if code, out := b.use(useOpts{}); code != http.StatusOK || out["v"] != float64(1) {
		t.Fatalf("version 1 beside it: %d %v", code, out)
	}

	p256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	p256Pub, _ := p256.PublicKey.Bytes()
	for name, o := range map[string]useOpts{
		"a P-256 key for v2":   {v: 2, sdkPub: p256Pub},
		"a short X-Wing key":   {v: 2, sdkPub: xwing[:1215]},
		"an X-Wing key for v1": {v: 1, sdkPub: xwing},
		"version 3":            {v: 3, sdkPub: xwing},
	} {
		if code, out := b.use(o); code != http.StatusBadRequest {
			t.Errorf("%s: %d %v", name, code, out)
		}
	}
}

// The scope is the site's to choose: a sign-in without offline_access has no
// refresh to add its key later.
func TestASignInThatCannotBeRefreshedUsesVouchersToo(t *testing.T) {
	e := newIDP(t, "tie", "")
	b := e.browser()
	b.mustToken(b.codeFor(true, "openid"), true)
	if b.refresh != "" {
		t.Fatal("precondition: no refresh token")
	}
	b.voucher()
	if code, out := b.use(useOpts{}); code != http.StatusOK {
		t.Fatalf("use: %d %v", code, out)
	}
}

func TestDeletingAnAccountDeletesItsFrameKeys(t *testing.T) {
	e := newIDP(t, "record", "")
	b := e.browser()
	b.mustToken(b.code(true), true)
	if b.frameKeys() != 1 {
		t.Fatal("precondition: one key")
	}
	if err := e.db.DeleteUserData("acct-1"); err != nil {
		t.Fatal(err)
	}
	if b.frameKeys() != 0 {
		t.Fatal("the frame keys outlive the account")
	}
}

// A client with its own subjects gets tokens for itself or its own apps, and
// reads its approvals with them. A token of the same sign-in for another app,
// or one of a client with shared subjects for an app, reads none.
func TestAClientWithItsOwnSubjectsReadsItsApprovals(t *testing.T) {
	const own, other = "2425f347ebdc4e80b0b1328757f34fc8", "ffffffffffffffffffffffffffffffff"
	for name, c := range map[string]struct {
		sector, scope, aud string
		ok                 bool
	}{
		"the client itself":                {"privasys-cli", "openid offline_access", "privasys-cli", true},
		"a platform asked for":             {"privasys-cli", "openid audience:privasys-platform-test", "privasys-cli", true},
		"its own app":                      {"privasys-cli", "openid audience:app:" + own, "app:" + own, true},
		"shared subjects, the platform":    {"", "openid", "privasys-platform", true},
		"shared subjects, an app":          {"", "openid audience:app:" + own, "app:" + own, false},
		"shared subjects, another service": {"", "openid audience:attestation-server", "attestation-server", false},
	} {
		e := newIDP(t, "record", "")
		if err := pinV1Sector(e.db, "privasys-cli", c.sector); err != nil {
			t.Fatal(err)
		}
		if err := e.reg.SetAppIDs("privasys-cli", []string{own}); err != nil {
			t.Fatal(err)
		}
		b := e.browser()
		b.mustToken(b.codeFor(true, c.scope), true)
		if aud := claimsOf(t, b.access)["aud"]; aud != c.aud {
			t.Fatalf("%s: audience %v, want %s", name, aud, c.aud)
		}
		b.voucher()
		get := httptest.NewRequest("GET", testIssuer+"/sessions/"+b.sid+"/encauth?host=app.example", nil)
		get.Header.Set("Authorization", "Bearer "+b.access)
		read, _, _ := e.do(get)
		used, _ := b.use(useOpts{})
		want := http.StatusOK
		if !c.ok {
			want = http.StatusUnauthorized
		}
		if read != want || used != want {
			t.Errorf("%s: read %d, use %d, want %d", name, read, used, want)
		}
		// Another app's token of this same sign-in.
		for _, aud := range []string{"app:" + other, "attestation-server", "another-client"} {
			foreign, err := e.iss.IssueAccessTokenWithTTL("acct-1", aud, b.sid, nil, nil, time.Minute)
			if err != nil {
				t.Fatal(err)
			}
			get.Header.Set("Authorization", "Bearer "+foreign)
			if code, _, _ := e.do(get); code != http.StatusUnauthorized {
				t.Errorf("%s: a token for %s reads an approval: %d", name, aud, code)
			}
			if code, _ := b.use(useOpts{bearer: foreign}); code != http.StatusUnauthorized {
				t.Errorf("%s: a token for %s uses an approval: %d", name, aud, code)
			}
		}
	}
}

func TestNobodyElseGetsAVoucher(t *testing.T) {
	e := newIDP(t, "record", "")
	b := e.browser()
	b.mustToken(b.code(true), true)
	b.voucher()
	// Another session of the same person, signed in at another client.
	other, err := e.sess.FindOrCreateForApp("acct-1", "another-client", "", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	otherToken, err := e.iss.IssueAccessTokenWithSID("acct-1", "privasys-platform", other.SID, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	stranger := e.browser()
	stranger.access, stranger.sid = b.access, b.sid

	refused := func(name string, who *browser, o useOpts, want int) {
		t.Helper()
		if code, out := who.use(o); code != want || out["payload"] != nil {
			t.Errorf("%s: %d %v, want %d", name, code, out, want)
		}
	}
	refused("a platform token of another session", b, useOpts{bearer: otherToken}, http.StatusForbidden)
	refused("a wallet's token", b, useOpts{bearer: "wallet:x"}, http.StatusForbidden)
	refused("no proof", b, useOpts{noProof: true}, http.StatusUnauthorized)
	refused("a key that is not recorded", stranger, useOpts{}, http.StatusForbidden)
	refused("a proof for another SDK key", b, useOpts{claims: map[string]any{"spk": hash([]byte("x"))}}, http.StatusUnauthorized)
	refused("a proof for another token", b, useOpts{claims: map[string]any{"ath": hash([]byte("x"))}}, http.StatusUnauthorized)
	refused("a proof for /token", b, useOpts{claims: map[string]any{"htu": testIssuer + "/token"}}, http.StatusUnauthorized)
	refused("no SDK key", b, useOpts{sdkPub: []byte{4}}, http.StatusBadRequest)
	refused("an app without a voucher", b, useOpts{host: "other.example"}, http.StatusNotFound)

	b.header = map[string]string{"Origin": "https://site.example.test", "Sec-Fetch-Site": "cross-site"}
	refused("a page that is not the frame", b, useOpts{}, http.StatusForbidden)
	b.header = map[string]string{"Sec-Fetch-Site": "same-origin"}

	// A proof sent again serves the same SDK key and no other.
	sdk, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	sdkPub, _ := sdk.PublicKey.Bytes()
	proof := b.proof("POST", "/sessions/"+b.sid+"/encauth/use", map[string]any{"ath": hash([]byte(b.access)), "spk": hash(sdkPub)})
	for range 2 {
		code, out := b.use(useOpts{sdkPub: sdkPub, proof: proof})
		claims := jwt.MapClaims{}
		if code == http.StatusOK {
			_, _, _ = jwt.NewParser().ParseUnverified(out["bind"].(string), claims)
		}
		if claims["spk"] != hash(sdkPub) {
			t.Fatalf("a proof for its own SDK key: %d %v", code, out)
		}
	}
	refused("the same proof with another SDK key", b, useOpts{proof: proof}, http.StatusUnauthorized)

	// The old route gives a voucher to the session's own token only.
	for _, c := range []struct {
		name, bearer string
		want         int
	}{{"its own token", b.access, http.StatusOK}, {"another session's", otherToken, http.StatusForbidden}, {"a wallet's", "wallet:x", http.StatusForbidden}} {
		r := httptest.NewRequest("GET", testIssuer+"/sessions/"+b.sid+"/encauth?host=app.example", nil)
		r.Header.Set("Authorization", "Bearer "+c.bearer)
		if code, out, _ := e.do(r); code != c.want || (code != http.StatusOK && out["payload"] != nil) || out["bind"] != nil {
			t.Errorf("GET with %s: %d %v", c.name, code, out)
		}
	}

	if err := e.sess.Revoke(b.sid); err != nil {
		t.Fatal(err)
	}
	if code, out := b.use(useOpts{}); code == http.StatusOK {
		t.Errorf("a revoked session: %v", out)
	}
	if b.frameKeys() != 0 {
		t.Error("revoking a session keeps its frame keys")
	}
}

// One person has one session at a client in all their browsers.
func TestTwoBrowsersOfOnePersonBothWork(t *testing.T) {
	e := newIDP(t, "tie", "")
	a, b := e.browser(), e.browser()
	a.mustToken(a.code(true), true)
	b.mustToken(b.code(true), true)
	if a.sid != b.sid {
		t.Fatal("precondition: one session")
	}
	a.voucher()
	for range 2 {
		for name, who := range map[string]*browser{"a": a, "b": b} {
			if code, out := who.use(useOpts{}); code != http.StatusOK {
				t.Fatalf("browser %s: %d %v", name, code, out)
			}
			who.mustToken(who.refreshForm(), true)
		}
	}
	// Neither can use the other's refresh token.
	a.refresh, b.refresh = b.refresh, a.refresh
	if code, _ := a.token(a.refreshForm(), true); code == http.StatusOK {
		t.Fatal("a browser used another one's refresh token")
	}
}

func TestOnlyTheFramesOwnSignInAddsAKey(t *testing.T) {
	e := newIDP(t, "record", "")
	// A redirect flow of the same client, by its code and by its refresh.
	b := e.browser()
	b.mustToken(b.code(false), true)
	b.mustToken(b.refreshForm(), true)
	if b.frameKeys() != 0 {
		t.Fatal("a redirect flow added a frame key")
	}
	// The frame's parameters from a page of another origin.
	b = e.browser()
	b.header = map[string]string{"Origin": "https://site.example.test", "Sec-Fetch-Site": "cross-site"}
	b.mustToken(b.code(true), true)
	b.mustToken(b.refreshForm(), true)
	if b.frameKeys() != 0 {
		t.Fatal("a page that is not the frame added a key")
	}
	// The frame's sign-in, redeemed by another page.
	b = e.browser()
	form := b.code(true)
	b.header = map[string]string{"Origin": "https://site.example.test", "Sec-Fetch-Site": "cross-site"}
	b.mustToken(form, true)
	if b.frameKeys() != 0 {
		t.Fatal("another page added a key to the frame's sign-in")
	}
	// A frame's sign-in without a key yet adds it at its refresh, and then
	// keeps it: an access token or another key changes nothing.
	b = e.browser()
	b.mustToken(b.code(true), false)
	b.mustToken(b.refreshForm(), true)
	if b.frameKeys() != 1 {
		t.Fatal("the frame's refresh added no key")
	}
	thief := e.browser()
	thief.refresh = b.refresh
	thief.mustToken(thief.refreshForm(), true) // record does not enforce
	thief.sid = b.sid
	if b.frameKeys() != 1 {
		t.Fatal("a sign-in that has a key took a second one")
	}
	b.voucher()
	if code, _ := thief.use(useOpts{}); code == http.StatusOK {
		t.Fatal("the second key got a voucher")
	}
}

// A refresh token from before frame keys does not say whose it is. It may add
// a key until the exception ends.
func TestAnOlderSignInAddsOneKeyUntilTheDate(t *testing.T) {
	day := 24 * time.Hour
	for name, c := range map[string]struct {
		until string
		keys  int
	}{
		"before the date": {time.Now().Add(2 * day).Format(time.DateOnly), 1},
		"after the date":  {time.Now().Add(-2 * day).Format(time.DateOnly), 0},
		"no exception":    {"", 0},
	} {
		e := newIDP(t, "record", c.until)
		b := e.browser()
		b.mustToken(b.code(true), false)
		if _, err := e.db.Exec(`UPDATE refresh_tokens SET origin = ''`); err != nil {
			t.Fatal(err)
		}
		b.mustToken(b.refreshForm(), true)
		b.mustToken(b.refreshForm(), true)
		if got := b.frameKeys(); got != c.keys {
			t.Errorf("%s: %d keys, want %d", name, got, c.keys)
		}
	}
}

func TestWhatEachSettingEnforcesAndTheWayBack(t *testing.T) {
	e := newIDP(t, "off", "")
	set := func(m FrameKeyMode) { e.frames.Mode = m }
	b := e.browser()
	b.mustToken(b.code(true), true)
	b.mustToken(b.refreshForm(), true)
	if b.frameKeys() != 0 {
		t.Fatal("off recorded a key")
	}
	set(FrameKeysRecord)
	b.mustToken(b.refreshForm(), true)
	b.mustToken(b.refreshForm(), false) // an older frame
	set(FrameKeysTie)
	if code, body := b.token(b.refreshForm(), false); code != http.StatusBadRequest || body["error"] != "invalid_grant" || body["reason"] != "frame_key" {
		t.Fatalf("tie, without a proof: %d %v", code, body)
	}
	lost := e.browser()
	lost.refresh = b.refresh
	if code, body := lost.token(lost.refreshForm(), true); code != http.StatusBadRequest || body["error"] != "invalid_grant" || body["reason"] != "frame_key" {
		t.Fatalf("tie, with another key: %d %v", code, body)
	}
	// The refusals spent nothing: the browser itself goes on.
	spent := b.refreshForm()
	b.mustToken(spent, true)
	// A spent token is not refused for the key: it does end the sign-in.
	if code, body := b.token(spent, true); code != http.StatusBadRequest || body["error"] != "invalid_grant" || body["reason"] != nil {
		t.Fatalf("tie, a spent token: %d %v", code, body)
	}
	// Back to an older frame: first the setting, then the frame.
	for _, m := range []FrameKeyMode{FrameKeysRecord, FrameKeysOff} {
		set(m)
		b.mustToken(b.refreshForm(), false)
	}
	set(FrameKeysTie)
	b.mustToken(b.refreshForm(), true) // and its key was kept all along
	// A sign-in without a key works in every setting.
	old := e.browser()
	old.mustToken(old.code(true), false)
	old.mustToken(old.refreshForm(), false)

	if _, err := NewFrameKeys(nil, "always", ""); err == nil {
		t.Error("an unknown setting was accepted")
	}
	if _, err := NewFrameKeys(nil, "record", "soon"); err == nil {
		t.Error("a date that is none was accepted")
	}
	if f, err := NewFrameKeys(nil, "", ""); err != nil || f.Mode != FrameKeysOff {
		t.Errorf("the default is %v (%v)", f, err)
	}
}

func TestARefusedProofSpendsNothing(t *testing.T) {
	e := newIDP(t, "tie", "")
	b := e.browser()
	form := b.code(true)
	for _, grant := range []func() url.Values{func() url.Values { return form }, b.refreshForm} {
		for name, proof := range map[string]string{"a broken proof": "x.y.z", "a proof for another route": b.proof("POST", "/authorize", nil)} {
			r := httptest.NewRequest("POST", testIssuer+"/token", strings.NewReader(grant().Encode()))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			r.Header.Set("DPoP", proof)
			if code, body, _ := e.do(r); code != http.StatusBadRequest || body["error"] != "invalid_dpop_proof" {
				t.Fatalf("%s: %d %v", name, code, body)
			}
		}
		b.nonce = "" // the first try is asked for a nonce, and spends nothing either
		b.mustToken(grant(), true)
	}
}

func TestASessionKeepsItsTwentyLatestBrowsers(t *testing.T) {
	e := newIDP(t, "record", "")
	first := e.browser()
	first.mustToken(first.code(true), true)
	for i := range 20 {
		if err := e.sess.RecordFrameKey(first.sid, fmt.Sprintf("key-%d", i)); err != nil {
			t.Fatal(err)
		}
	}
	if n := first.frameKeys(); n != 20 {
		t.Fatalf("%d keys", n)
	}
	first.voucher()
	if code, out := first.use(useOpts{}); code != http.StatusForbidden || out["error"] != "frame_key_unknown" {
		t.Fatalf("the browser that fell out: %d %v", code, out)
	}
	// It refreshes, as the frame does then, and is known again.
	first.mustToken(first.refreshForm(), true)
	if code, out := first.use(useOpts{}); code != http.StatusOK {
		t.Fatalf("after its refresh: %d %v", code, out)
	}
}

// Going back to the build before frame keys leaves its database as it is: what
// that build writes is an older sign-in to this one.
func TestAnOlderBuildWorksOnThisDatabase(t *testing.T) {
	e := newIDP(t, "record", time.Now().Add(48*time.Hour).Format(time.DateOnly))
	b := e.browser()
	b.mustToken(b.code(true), true)
	if _, err := e.db.Exec(
		"INSERT INTO refresh_tokens (token_hash, user_id, client_id, scope, sid, expires_at) VALUES (?, ?, ?, ?, ?, ?)",
		hashRefreshToken("from-the-older-build"), "acct-1", "privasys-cli", "openid offline_access", b.sid, time.Now().Add(time.Hour),
	); err != nil {
		t.Fatal(err)
	}
	old := e.browser()
	old.refresh = "from-the-older-build"
	old.mustToken(old.refreshForm(), true)
	if n := old.frameKeys(); n != 2 {
		t.Fatalf("%d keys, want both browsers'", n)
	}
}
