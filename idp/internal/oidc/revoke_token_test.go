// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package oidc

import (
	"bytes"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"

	"github.com/Privasys/idp/internal/spend"
)

// revokeToken posts to the revocation endpoint. The body goes back as text:
// a success has none.
func (e *idpEnv) revokeToken(query string, form url.Values, basic ...string) (int, string) {
	r := httptest.NewRequest("POST", testIssuer+RevokeTokenPath+query, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if len(basic) == 2 {
		r.SetBasicAuth(basic[0], basic[1])
	}
	rec := httptest.NewRecorder()
	HandleRevokeToken(e.reg, e.db)(rec, r)
	return rec.Code, rec.Body.String()
}

func (b *browser) revokeForm() url.Values {
	return url.Values{"token": {b.refresh}, "token_type_hint": {"refresh_token"}, "client_id": {"privasys-cli"}}
}

func TestRevokingATokenEndsOneBrowserOnly(t *testing.T) {
	e := newIDP(t, "tie", "")
	one, two := e.browser(), e.browser()
	one.mustToken(one.code(true), true)
	two.mustToken(two.code(true), true)
	if one.sid == "" || one.sid != two.sid {
		t.Fatalf("two browsers of one account and client share the sid: %q %q", one.sid, two.sid)
	}
	two.voucher()
	keys := two.frameKeys()
	if keys == 0 {
		t.Fatal("no frame key is recorded")
	}
	consents, err := spend.NewStore(e.db, e.sess)
	if err != nil {
		t.Fatal(err)
	}
	e.sess.SetRevokeHook(func(sid string) { _ = consents.RevokeBySID(sid) })
	// A consent even on this very sid, which the hook would end.
	if _, err := e.db.Exec(`INSERT INTO spend_consents (user_id, app_id, app_host, app_name, cap, sid, created_at, updated_at, app_subject, ledger_handle, wallet_sig, holder_pub)
		VALUES ('acct-1', 'app', 'app.example', 'App', 5, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, 'subj', 'h', '', '')`, two.sid); err != nil {
		t.Fatal(err)
	}

	copied := one.refreshForm()
	if code, body := e.revokeToken("", one.revokeForm()); code != http.StatusOK || body != "" {
		t.Fatalf("revoke: %d %q", code, body)
	}
	if code, body := one.token(copied, true); code != http.StatusBadRequest || body["error"] != "invalid_grant" {
		t.Fatalf("the token after the sign-out: %d %v", code, body)
	}

	if !e.sess.IsActive(two.sid) {
		t.Fatal("the shared session ended")
	}
	if n := two.frameKeys(); n != keys {
		t.Fatalf("frame keys: %d, were %d", n, keys)
	}
	if code, out := two.use(useOpts{}); code != http.StatusOK {
		t.Fatalf("the app's approval: %d %v", code, out)
	}
	if _, err := consents.GetBySubject("subj", "app"); err != nil {
		t.Fatalf("the consent to spend: %v", err)
	}
	two.mustToken(two.refreshForm(), true)
}

func TestRevokeTokenSaysNothingOfATokenThatIsNotTheClients(t *testing.T) {
	e := newIDP(t, "record", "")
	b := e.browser()
	b.mustToken(b.code(true), true)
	hash, _ := bcrypt.GenerateFromPassword([]byte("s3cret"), bcrypt.MinCost)
	addClient := func(id, secret string) {
		if _, err := e.db.Exec(`INSERT INTO clients (client_id, client_name, client_secret, redirect_uris) VALUES (?, ?, ?, '[]')`, id, id, secret); err != nil {
			t.Fatal(err)
		}
	}
	addClient("other-public", "")
	addClient("confidential", string(hash))

	for name, form := range map[string]url.Values{
		"unknown token":          {"token": {"nothing"}, "client_id": {"privasys-cli"}},
		"another client's token": {"token": {b.refresh}, "client_id": {"other-public"}},
		"with its secret":        {"token": {b.refresh}, "client_id": {"confidential"}, "client_secret": {"s3cret"}},
		"an access token":        {"token": {b.access}, "token_type_hint": {"access_token"}, "client_id": {"privasys-cli"}},
	} {
		if code, body := e.revokeToken("", form); code != http.StatusOK || body != "" {
			t.Fatalf("%s: %d %q", name, code, body)
		}
	}
	if code, _ := e.revokeToken("", url.Values{"token": {b.refresh}}, "confidential", "s3cret"); code != http.StatusOK {
		t.Fatalf("basic authentication: %d", code)
	}
	for name, c := range map[string]struct {
		query string
		form  url.Values
		want  int
	}{
		"no secret":      {"", url.Values{"token": {b.refresh}, "client_id": {"confidential"}}, http.StatusUnauthorized},
		"wrong secret":   {"", url.Values{"token": {b.refresh}, "client_id": {"confidential"}, "client_secret": {"no"}}, http.StatusUnauthorized},
		"unknown client": {"", url.Values{"token": {b.refresh}, "client_id": {"nobody"}}, http.StatusBadRequest},
		"no token":       {"", url.Values{"client_id": {"privasys-cli"}}, http.StatusBadRequest},
		"in the URL":     {"?" + b.revokeForm().Encode(), url.Values{"client_id": {"privasys-cli"}}, http.StatusBadRequest},
		"too large":      {"", url.Values{"token": {strings.Repeat("a", 9<<10)}, "client_id": {"privasys-cli"}}, http.StatusBadRequest},
	} {
		if code, _ := e.revokeToken(c.query, c.form); code != c.want {
			t.Fatalf("%s: %d, want %d", name, code, c.want)
		}
	}
	b.mustToken(b.refreshForm(), true) // the sign-in stands after all of it
}

// The endpoint answers after a failure of the database too, without the token.
func TestRevokeTokenLogsNoToken(t *testing.T) {
	e := newIDP(t, "record", "")
	b := e.browser()
	b.mustToken(b.code(true), true)
	if _, err := e.db.Exec(`ALTER TABLE refresh_tokens RENAME TO away`); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	log.SetOutput(&out)
	defer log.SetOutput(os.Stderr)
	if code, _ := e.revokeToken("", b.revokeForm()); code != http.StatusServiceUnavailable {
		t.Fatalf("with no table: %d", code)
	}
	if out.Len() == 0 || strings.Contains(out.String(), b.refresh) || strings.Contains(out.String(), hashRefreshToken(b.refresh)) {
		t.Fatalf("log: %q", out.String())
	}
}
