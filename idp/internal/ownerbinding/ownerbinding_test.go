// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package ownerbinding

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/Privasys/idp/internal/clients"
	"github.com/Privasys/idp/internal/sessions"
	"github.com/Privasys/idp/internal/store"
	"github.com/Privasys/idp/internal/tokens"
)

const (
	driveApp = "cf7a0d585468416884c341ebe0ce4025"
	otherApp = "d72eae3c8f2e4e7b9db257b4ae62adfa"
	account  = "acct-1"
)

type env struct {
	iss  *tokens.Issuer
	reg  *clients.Registry
	sess *sessions.Store
	db   *store.DB
}

func newEnv(t *testing.T) *env {
	t.Helper()
	dir := t.TempDir()
	db, err := store.Open(filepath.Join(dir, "idp.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	iss, err := tokens.NewIssuer(filepath.Join(dir, "k.pem"), "https://privasys.id")
	if err != nil {
		t.Fatal(err)
	}
	root := make([]byte, 32)
	_, _ = rand.Read(root)
	if err := os.WriteFile(filepath.Join(dir, "subject-root.key"), []byte(hex.EncodeToString(root)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := iss.UseSubjectRoot(filepath.Join(dir, "subject-root.key"), true, db); err != nil {
		t.Fatal(err)
	}
	reg := clients.NewRegistry(db)
	reg.SetSubjectRootLoaded(true)
	for _, id := range []string{"privasys-drive", "other-site", "shared-site"} {
		if _, err := reg.RegisterWithID(id, id, []string{"https://" + id + "/cb"}, "", []string{"email"}); err != nil {
			t.Fatal(err)
		}
	}
	for _, id := range []string{"privasys-drive", "other-site"} {
		if err := reg.GiveOwnSector(id); err != nil {
			t.Fatal(err)
		}
	}
	if err := reg.SetAppIDs("privasys-drive", []string{driveApp}); err != nil {
		t.Fatal(err)
	}
	if err := reg.SetAppIDs("shared-site", []string{otherApp}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("INSERT OR IGNORE INTO users (user_id) VALUES (?)", account); err != nil {
		t.Fatal(err)
	}
	st, err := sessions.New(db)
	if err != nil {
		t.Fatal(err)
	}
	iss.SetAccountResolver(st.ActiveAccount)
	return &env{iss: iss, reg: reg, sess: st, db: db}
}

// session opens a live session for the account at a client and returns its
// sid and an access token in that client's subject.
func (e *env) session(t *testing.T, client string) (string, string) {
	t.Helper()
	sid := sessions.NewSID()
	if _, err := e.sess.Create(sid, account, client, "", time.Hour); err != nil {
		t.Fatal(err)
	}
	return sid, e.token(t, sid, e.iss.SubjectFor(account, e.reg.SectorOf(client)))
}

func (e *env) token(t *testing.T, sid, sub string) string {
	t.Helper()
	tok, err := e.iss.IssueAccessTokenWithSID(sub, "privasys-drive", sid, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func call(h http.Handler, bearer, app string) (int, map[string]any) {
	req := httptest.NewRequest("POST", "/session/owner-binding", strings.NewReader(`{"app_id":"`+app+`"}`))
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

// The statement: Drive's subject and the account, for Drive's app, five
// minutes, a one-use id, its own header type; and no access-token verifier
// takes it, nor a copy re-headed as an access token.
func TestOwnerBindingIssued(t *testing.T) {
	e := newEnv(t)
	h := New(e.iss, e.reg, e.sess, []string{"privasys-drive"})
	_, tok := e.session(t, "privasys-drive")
	driveSub := e.iss.SubjectFor(account, e.reg.SectorOf("privasys-drive"))

	var logs bytes.Buffer
	log.SetOutput(&logs)
	defer log.SetOutput(os.Stderr)
	code, out := call(h, tok, strings.ToUpper(driveApp))
	if code != http.StatusOK {
		t.Fatalf("issue: %d %v", code, out)
	}
	st, _ := out["statement"].(string)
	parsed, _, err := jwt.NewParser().ParseUnverified(st, jwt.MapClaims{})
	if err != nil {
		t.Fatal(err)
	}
	c := parsed.Claims.(jwt.MapClaims)
	if parsed.Header["typ"] != tokens.OwnerBindingTyp || c["aud"] != tokens.OwnerBindingAudiencePrefix+driveApp ||
		c["purpose"] != tokens.OwnerBindingPurpose || c["app_sub"] != driveSub || c["account"] != account ||
		c["iss"] != "https://privasys.id" || len(c["jti"].(string)) != 32 {
		t.Fatalf("statement: %v %v", parsed.Header, c)
	}
	if _, has := c["sub"]; has {
		t.Fatal("the statement carries a sub")
	}
	if _, has := c["typ"]; has {
		t.Fatal("the statement carries a typ claim")
	}
	if exp, iat := c["exp"].(float64), c["iat"].(float64); exp-iat != tokens.OwnerBindingTTL.Seconds() {
		t.Fatalf("lifetime %v", exp-iat)
	}
	if _, err := e.iss.VerifyAccessToken(st); err == nil {
		t.Fatal("VerifyAccessToken took the statement")
	}
	if _, err := e.iss.VerifyAccessTokenFor(st, func(string) bool { return true }); err == nil {
		t.Fatal("VerifyAccessTokenFor took the statement")
	}
	// Re-headed as JWT with typ at+jwt: the signature no longer holds.
	parts := strings.Split(st, ".")
	hdr, _ := json.Marshal(map[string]any{"alg": "ES256", "typ": "JWT", "kid": parsed.Header["kid"]})
	c["typ"] = "at+jwt"
	body, _ := json.Marshal(c)
	forged := base64.RawURLEncoding.EncodeToString(hdr) + "." + base64.RawURLEncoding.EncodeToString(body) + "." + parts[2]
	if _, err := e.iss.VerifyAccessTokenFor(forged, func(string) bool { return true }); err == nil {
		t.Fatal("a re-headed statement passed as an access token")
	}
	if strings.Contains(logs.String(), account) || strings.Contains(logs.String(), driveSub) {
		t.Fatalf("a subject or the account was logged: %s", logs.String())
	}
}

// Every refusal: no or bad bearer; another client's token on the same
// session; a session of a client not on the list; an empty list; an API-key
// session; a revoked session; an app the client does not stand for; a shared
// client; and the hourly limit.
func TestOwnerBindingRefusals(t *testing.T) {
	e := newEnv(t)
	h := New(e.iss, e.reg, e.sess, []string{"privasys-drive", "shared-site", "api-key"})
	sid, tok := e.session(t, "privasys-drive")

	if code, _ := call(h, "", driveApp); code != http.StatusUnauthorized {
		t.Errorf("no bearer: %d", code)
	}
	if code, _ := call(h, "not-a-token", driveApp); code != http.StatusUnauthorized {
		t.Errorf("bad bearer: %d", code)
	}
	// The same session, a token in another client's subject.
	other := e.token(t, sid, e.iss.SubjectFor(account, e.reg.SectorOf("other-site")))
	if code, _ := call(h, other, driveApp); code != http.StatusForbidden {
		t.Errorf("another client's subject on Drive's session: %d", code)
	}
	// A session of another (own-sector) client, not on the list.
	_, otherTok := e.session(t, "other-site")
	if code, _ := call(h, otherTok, driveApp); code != http.StatusForbidden {
		t.Errorf("a client not on the list: %d", code)
	}
	if code, _ := call(New(e.iss, e.reg, e.sess, nil), tok, driveApp); code != http.StatusForbidden {
		t.Errorf("an empty list: %d", code)
	}
	// An API-key session, even if its kind were listed.
	akSID := sessions.NewSID()
	if _, err := e.sess.Create(akSID, account, "api-key", "", time.Hour); err != nil {
		t.Fatal(err)
	}
	if code, _ := call(h, e.token(t, akSID, account), driveApp); code != http.StatusConflict && code != http.StatusForbidden {
		t.Errorf("an API-key session: %d", code)
	}
	if code, _ := call(h, tok, otherApp); code != http.StatusForbidden {
		t.Errorf("an app Drive does not stand for: %d", code)
	}
	_, sharedTok := e.session(t, "shared-site")
	if code, _ := call(h, sharedTok, otherApp); code != http.StatusConflict {
		t.Errorf("a shared client: %d", code)
	}
	for i := 0; i < PerSessionPerHour; i++ {
		if code, out := call(h, tok, driveApp); code != http.StatusOK {
			t.Fatalf("issue %d: %d %v", i, code, out)
		}
	}
	if code, _ := call(h, tok, driveApp); code != http.StatusTooManyRequests {
		t.Errorf("past the hourly limit: %d", code)
	}
	revSID, revTok := e.session(t, "privasys-drive")
	if err := e.sess.Revoke(revSID); err != nil {
		t.Fatal(err)
	}
	if code, _ := call(h, revTok, driveApp); code != http.StatusUnauthorized {
		t.Errorf("a revoked session: %d", code)
	}
}

// The limiter forgets a session an hour after its last statement, so it
// holds only the last hour's sessions; and the limit itself lapses then.
func TestOwnerBindingLimiterForgets(t *testing.T) {
	h := New(nil, nil, nil, nil)
	at := time.Unix(1_800_000_000, 0)
	h.now = func() time.Time { return at }
	for i := 0; i < PerSessionPerHour; i++ {
		if !h.take("old") {
			t.Fatalf("take %d refused", i)
		}
	}
	if h.take("old") {
		t.Fatal("past the limit")
	}
	at = at.Add(time.Hour + time.Second)
	if !h.take("new") {
		t.Fatal("a new session refused")
	}
	if _, kept := h.seen["old"]; kept || len(h.seen) != 1 {
		t.Fatalf("an hour later the map still holds the old session: %d entries", len(h.seen))
	}
	if !h.take("old") {
		t.Fatal("the old session's limit did not lapse")
	}
}
