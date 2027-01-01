// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Privasys/idp/internal/accountdeletion"
	"github.com/Privasys/idp/internal/accountfp"
	"github.com/Privasys/idp/internal/appmessages"
	"github.com/Privasys/idp/internal/apps"
	"github.com/Privasys/idp/internal/capasks"
	"github.com/Privasys/idp/internal/clients"
	"github.com/Privasys/idp/internal/exportrole"
	"github.com/Privasys/idp/internal/fido2"
	"github.com/Privasys/idp/internal/notifymute"
	"github.com/Privasys/idp/internal/recovery"
	"github.com/Privasys/idp/internal/sessions"
	"github.com/Privasys/idp/internal/spend"
	"github.com/Privasys/idp/internal/store"
	"github.com/Privasys/idp/internal/tokens"
)

// routeBearers is who may call each route of a person's account.
//
//	wallet    their wallet session only
//	either    their wallet session, or their platform access token
//	platform  their platform access token only
//	none      no bearer: public, or proven by something in the request
//
// A new route is refused here until it is listed. "either" needs a caller
// that holds no wallet session, and is never for a route that changes how an
// account is opened.
var routeBearers = map[string]string{
	"GET /account-deletion":              "either", // the account page
	"GET /account-deletion/check":        "either",
	"POST /account-deletion/request":     "either",
	"GET /account-deletion/request/{id}": "either",
	"POST /account-deletion":             "wallet",
	"DELETE /account-deletion":           "wallet",
	"POST /account-deletion/identity":    "none",
	"GET /account-deletion/tombstone":    "none",

	"POST /recovery/phrase/regenerate":      "wallet",
	"POST /recovery/phrase/register":        "wallet",
	"DELETE /recovery/phrase":               "wallet",
	"GET /recovery/phrase/status":           "wallet", // or ?user_id=
	"POST /recovery/codes":                  "wallet",
	"GET /recovery/codes":                   "wallet",
	"DELETE /recovery/codes":                "wallet",
	"PUT /recovery/backup":                  "wallet",
	"GET /recovery/backup":                  "wallet",
	"PUT /recovery/identity-key":            "wallet",
	"PUT /recovery/identity-index":          "wallet",
	"GET /recovery/identity-index":          "wallet",
	"PUT /recovery/grants-index":            "either", // the wallet, for its platform identity
	"GET /recovery/grants-index":            "either",
	"PUT /recovery/holder-record":           "either",
	"GET /recovery/holder-record":           "either", // and the command line
	"POST /recovery/begin":                  "none",
	"GET /recovery/status":                  "none",
	"POST /recovery/complete":               "none",
	"POST /recovery/identity/begin":         "none",
	"POST /recovery/identity/enrol":         "none",
	"POST /recovery/identity/revoke-device": "none",

	"GET /guardians":                   "wallet",
	"POST /guardians/invite":           "wallet",
	"GET /guardians/invite":            "none",
	"POST /guardians/add":              "wallet",
	"POST /guardians/accept-invite":    "wallet",
	"DELETE /guardians":                "wallet",
	"POST /guardians/respond":          "wallet",
	"POST /guardians/approve":          "wallet",
	"GET /guardians/invites":           "wallet",
	"GET /guardians/recovery-requests": "wallet",
	"GET /guardians/qr":                "wallet",

	"GET /devices":                    "wallet",
	"DELETE /devices":                 "wallet",
	"POST /devices/enrol-ticket":      "wallet",
	"POST /devices/enrol":             "none",
	"POST /devices/revoke":            "wallet",
	"POST /devices/pair":              "none",
	"PUT /devices/pair/{slot}":        "wallet",
	"GET /devices/pair/{slot}":        "none",
	"GET /devices/pair/{slot}/key":    "none",
	"POST /devices/invite":            "wallet",
	"PUT /devices/invite/{invite}":    "none",
	"GET /devices/invite/{invite}":    "none",
	"DELETE /devices/invite/{invite}": "wallet",
	"POST /devices/relay":             "none",
	"GET /devices/relay":              "none",
	"POST /push-token":                "wallet",
	"POST /push-token/bind":           "none",
	"POST /push-token/registrations":  "none",
	"POST /push-token/drop":           "none",
	"POST /push/dismiss":              "none",

	"PUT /wallet/notify-mutes/{app_id}":           "wallet",
	"DELETE /wallet/notify-mutes/{app_id}":        "wallet",
	"DELETE /wallet/apps/{app_id}":                "wallet",
	"GET /wallet/app-messages":                    "either",
	"DELETE /wallet/app-messages/{id}":            "either",
	"POST /wallet/app-forms/{id}/begin":           "either",
	"POST /wallet/app-forms/{id}/answer":          "either",
	"POST /wallet/approvals/{id}/begin":           "either",
	"POST /wallet/approvals/{id}/answer":          "either",
	"GET /capability-requests/pending":            "either",
	"DELETE /capability-requests/pending/{nonce}": "either",

	"GET /wallet/role-grants/pending":          "wallet",
	"POST /wallet/role-grants/{id}/begin":      "wallet",
	"POST /wallet/role-grants/{id}/answer":     "wallet",
	"GET /app-roles/{app}/exporters":           "platform",
	"POST /app-roles/{app}/exporters":          "platform",
	"DELETE /app-roles/{app}/exporters/{user}": "platform",
	"GET /app-roles/{app}/grants/{id}":         "platform",
	"POST /app-roles/{app}/fingerprints":       "platform",
}

// listedMux is a mux that remembers its patterns.
type listedMux struct {
	*http.ServeMux
	patterns []string
}

func (m *listedMux) HandleFunc(pattern string, h func(http.ResponseWriter, *http.Request)) {
	m.patterns = append(m.patterns, pattern)
	m.ServeMux.HandleFunc(pattern, h)
}

// account is the rig's one account.
const account = "long-account-id"

// accountRig is the account routes as the server registers them. account has a
// wallet session ("session") and a platform sign-in (platform).
type accountRig struct {
	t        *testing.T
	db       *store.DB
	mux      *listedMux
	platform string
}

func newAccountRig(t *testing.T) *accountRig {
	t.Helper()
	dir := t.TempDir()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	db, err := store.Open(filepath.Join(dir, "idp.db"))
	must(err)
	t.Cleanup(func() { db.Close() })
	issuer, err := tokens.NewIssuer(filepath.Join(dir, "signing.pem"), "https://privasys.id")
	must(err)
	sess, err := sessions.New(db)
	must(err)
	reg := clients.NewRegistry(db)
	spends, err := spend.NewStore(db, sess)
	must(err)
	messages, err := appmessages.New(db.DB)
	must(err)
	roles, err := exportrole.New(db, nil)
	must(err)
	f2, err := fido2.NewHandler(fido2.Config{RPID: "privasys.id", RPDisplayName: "Privasys", RPOrigins: []string{"https://privasys.id"}, DB: db})
	must(err)
	must(db.EnsureUser(account))
	live, err := sess.Create("sid", account, tokens.PlatformAudience, "", time.Hour)
	must(err)
	platform, err := issuer.IssueAccessTokenWithSID(account, tokens.PlatformAudience, live.SID, nil, nil)
	must(err)
	bySession := func(token string) (string, bool) { return account, token == "session" }

	rec := recovery.NewHandler(db, &recovery.Mailer{}, issuer)
	rec.SetWalletSessionResolver(bySession)
	rec.SetTombstoneKey([]byte("test"))
	asks := capasks.New()
	mux := &listedMux{ServeMux: http.NewServeMux()}
	registerAccountRoutes(mux, accountRoutes{
		recovery: rec,
		deletion: accountdeletion.New(accountdeletion.Deps{
			DB: db, AuthBearer: rec.WalletSessionOrPlatformToken, WalletSession: rec.WalletSession,
			FreshWalletSession: func(token string, _ time.Duration) (string, bool) { return bySession(token) },
			VerifyIdentity:     rec.VerifyIdentitySignature,
			PlatformSubject:    func(u string) string { return u },
			TombstoneKey:       []byte("test"),
		}),
		mutes: notifymute.New(db, []byte("test")), messages: messages, asks: asks,
		forms:     f2.NewAppForms(messages, issuer, rec.WalletSessionOrPlatformToken),
		approvals: f2.NewApprovals(messages, issuer, rec.WalletSessionOrPlatformToken),
		removeApp: &apps.Remover{Sessions: sess, Spend: spends, Asks: asks, Messages: messages, Clients: reg},
	})
	fp := accountfp.New([]byte("test"))
	grants := f2.NewRoleGrants(db, roles, fp, rec.WalletSession)
	registerExportRoleRoutes(mux, &exportrole.Handlers{S: roles, Person: platformPerson(issuer, sess), Started: grants.Notify, FP: fp}, grants)
	mux.HandleFunc("POST /fido2/register/begin", f2.BeginRegistration)
	return &accountRig{t: t, db: db, mux: mux, platform: platform}
}

func (a *accountRig) call(pattern, bearer, body string) *httptest.ResponseRecorder {
	method, path, _ := strings.Cut(regexp.MustCompile(`\{[a-z_]+\}`).ReplaceAllString(pattern, "0123"), " ")
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	if bearer != "" {
		r.Header.Set("Authorization", bearer)
	}
	w := httptest.NewRecorder()
	a.mux.ServeHTTP(w, r)
	return w
}

func TestTheBearerOfEveryAccountRoute(t *testing.T) {
	a := newAccountRig(t)
	registered := map[string]bool{"POST /fido2/register/begin": true}
	for _, p := range a.mux.patterns {
		if registered[p] {
			continue
		}
		registered[p] = true
		who := routeBearers[p]
		if who == "" {
			t.Errorf("%s: say in routeBearers who may call it", p)
			continue
		}
		unknown := a.call(p, "", "{}").Code
		for name, c := range map[string]struct {
			bearer string
			taken  bool
		}{
			"a wallet session":      {"Bearer wallet:session", who == "wallet" || who == "either"},
			"a platform token":      {"Bearer " + a.platform, who == "platform" || who == "either"},
			"another session":       {"Bearer wallet:other", false},
			"an empty session":      {"Bearer wallet:", false},
			"a token as a session":  {"Bearer wallet:" + a.platform, false},
			"a session as a token":  {"Bearer session", false},
			"an empty bearer":       {"Bearer ", false},
			"a token without a sub": {"Bearer a.b.c", false},
		} {
			code := a.call(p, c.bearer, "{}").Code
			if who == "none" {
				if code != unknown {
					t.Errorf("%s takes no bearer, and answers %s with %d, not %d", p, name, code, unknown)
				}
			} else if (code != http.StatusUnauthorized) != c.taken {
				t.Errorf("%s (%s), %s: %d", p, who, name, code)
			}
		}
		if who != "none" && unknown != http.StatusUnauthorized {
			t.Errorf("%s (%s), no bearer: %d", p, who, unknown)
		}
	}
	for p := range routeBearers {
		if !registered[p] {
			t.Errorf("%s is listed and not registered", p)
		}
	}
}

// Each change of how an account is opened leaves one line: the route, the
// answer and the start of the account's id, and nothing the request carried.
func TestAChangeOfAnAccountLeavesALine(t *testing.T) {
	a := newAccountRig(t)
	var out bytes.Buffer
	log.SetOutput(&out)
	defer log.SetOutput(os.Stderr)
	line := func(pattern, bearer, body string) (string, *httptest.ResponseRecorder) {
		out.Reset()
		w := a.call(pattern, bearer, body)
		_, text, _ := strings.Cut(strings.TrimSpace(out.String()), "[account] ")
		return text, w
	}
	for _, p := range []string{
		"POST /recovery/phrase/regenerate", "POST /recovery/phrase/register", "DELETE /recovery/phrase",
		"POST /recovery/codes", "DELETE /recovery/codes", "PUT /recovery/identity-key", "POST /recovery/identity/enrol",
		"POST /guardians/invite", "POST /guardians/add", "POST /guardians/accept-invite", "DELETE /guardians",
		"POST /guardians/respond", "POST /guardians/approve",
		"POST /devices/enrol-ticket", "POST /devices/enrol", "POST /devices/invite", "POST /devices/revoke", "DELETE /devices",
	} {
		if got, w := line(p, "", "{}"); got != fmt.Sprintf("%s: %d, account not known", p, w.Code) {
			t.Errorf("%s: %q", p, got)
		}
	}
	hash := strings.Repeat("a", 64)
	var ticket struct{ Ticket string }
	got, w := line("POST /devices/enrol-ticket", "Bearer wallet:session", "")
	if err := json.Unmarshal(w.Body.Bytes(), &ticket); err != nil {
		t.Fatal(err)
	}
	if got != "POST /devices/enrol-ticket: 200, account long-acc…" {
		t.Errorf("a ticket: %q", got)
	}
	for _, c := range []struct{ pattern, bearer, body, want string }{
		{"POST /devices/enrol", "", `{"ticket":"` + ticket.Ticket + `"}`, "200, account long-acc…"},
		{"POST /devices/enrol", "", `{"ticket":"` + ticket.Ticket + `"}`, "403, account not known"},
		{"POST /devices/enrol-ticket", "Bearer " + a.platform, "", "401, account not known"},
		{"POST /recovery/phrase/register", "Bearer wallet:session", `{"phrase_hash":"` + hash + `"}`, "200, account long-acc…"},
		{"POST /guardians/invite", "Bearer wallet:session", `{"guardian_email":"ada@example.com","threshold":9}`, "200, account long-acc…"},
		{"POST /guardians/add", "Bearer wallet:session", `{"guardian_id":"somebody-else","threshold":1}`, ""},
	} {
		got, w := line(c.pattern, c.bearer, c.body)
		if c.want != "" && got != c.pattern+": "+c.want {
			t.Errorf("%s: %q (%s)", c.pattern, got, w.Body)
		}
		if !strings.HasPrefix(got, c.pattern+": ") || strings.Count(got, "\n") != 0 {
			t.Errorf("%s: not one line: %q", c.pattern, got)
		}
		for _, secret := range []string{ticket.Ticket, hash, "ada@", "somebody-else", a.platform, account} {
			if strings.Contains(out.String(), secret) {
				t.Errorf("%s: the log carries %.12s", c.pattern, secret)
			}
		}
	}
}

// The handlers behind these routes are registered in the two functions the
// test above reads, and nowhere else.
func TestNoAccountRouteIsRegisteredElsewhere(t *testing.T) {
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	_, main, ok := strings.Cut(string(src), "\nfunc main() {")
	if !ok {
		t.Fatal("no main")
	}
	elsewhere := regexp.MustCompile(`(recoveryHandler|accountDeletion|appForms|approvals|roleGrants)\.(Handle|Register)|HandleFunc\([^\n]*(\n[^\n]*)?recoveryHandler\.`)
	if found := elsewhere.FindAllString(main, -1); len(found) > 0 {
		t.Errorf("registered in main, not in registerAccountRoutes: %q", found)
	}
}

// A platform sign-in opens no account: it gets no ticket for another phone,
// without one no passkey is added, and nothing a recovery rests on changes.
func TestAPlatformSignInAddsNoWayIn(t *testing.T) {
	a := newAccountRig(t)
	token := "Bearer " + a.platform
	for p, body := range map[string]string{
		"POST /devices/enrol-ticket":     "",
		"POST /devices/invite":           "{}",
		"POST /recovery/phrase/register": `{"phrase_hash":"` + strings.Repeat("a", 64) + `"}`,
		"POST /recovery/codes":           "",
		"POST /guardians/add":            `{"guardian_id":"other","threshold":1}`,
		"PUT /recovery/identity-key":     `{"public_key":"` + strings.Repeat("A", 43) + `"}`,
		"POST /push-token":               `{"push_token":"ExponentPushToken[x]"}`,
	} {
		if w := a.call(p, token, body); w.Code != http.StatusUnauthorized {
			t.Errorf("%s: %d %s", p, w.Code, w.Body)
		}
	}
	for _, table := range []string{"recovery_requests", "recovery_codes", "guardians", "push_tokens"} {
		var n int
		if err := a.db.QueryRow("SELECT COUNT(*) FROM " + table).Scan(&n); err != nil || n != 0 {
			t.Errorf("%s: %d rows (%v)", table, n, err)
		}
	}
	register := `{"userName":"x","userHandle":"` + account + `"}`
	if w := a.call("POST /fido2/register/begin", "", register); w.Code != http.StatusForbidden {
		t.Errorf("a passkey for the account, without a ticket: %d %s", w.Code, w.Body)
	}

	// The same steps from a phone that holds the account.
	w := a.call("POST /devices/enrol-ticket", "Bearer wallet:session", "")
	var out struct{ Ticket string }
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || w.Code != http.StatusOK || out.Ticket == "" {
		t.Fatalf("a ticket: %d %s", w.Code, w.Body)
	}
	if w := a.call("POST /devices/enrol", "", `{"ticket":"`+out.Ticket+`"}`); w.Code != http.StatusOK {
		t.Fatalf("its use: %d %s", w.Code, w.Body)
	}
	if w := a.call("POST /fido2/register/begin", "", register); w.Code != http.StatusOK {
		t.Errorf("a passkey with a ticket: %d %s", w.Code, w.Body)
	}
}
