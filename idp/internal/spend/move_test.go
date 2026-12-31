// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package spend_test

import (
	"bytes"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Privasys/idp/internal/clients"
	"github.com/Privasys/idp/internal/sessions"
	"github.com/Privasys/idp/internal/spend"
	"github.com/Privasys/idp/internal/store"
	"github.com/Privasys/idp/internal/tokens"
)

var (
	appOne   = strings.Repeat("1", 32)
	appTwo   = strings.Repeat("2", 32)
	appThree = strings.Repeat("3", 32)
)

// moveRig wires the registry, the consents and the subjects as cmd/idp does.
type moveRig struct {
	t    *testing.T
	db   *store.DB
	reg  *clients.Registry
	st   *spend.Store
	sess *sessions.Store
	iss  *tokens.Issuer
	h    *spend.Handler
}

func newMoveRig(t *testing.T) *moveRig {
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
	iss, err := tokens.NewIssuer(filepath.Join(dir, "k.pem"), "https://idp.test")
	must(err)
	root := filepath.Join(dir, "subject-root.key")
	must(os.WriteFile(root, []byte(hex.EncodeToString(bytes.Repeat([]byte{7}, 32))+"\n"), 0o600))
	_, err = iss.UseSubjectRoot(root, true, db)
	must(err)
	sess, err := sessions.New(db)
	must(err)
	st, err := spend.NewStore(db, sess)
	must(err)
	reg := clients.NewRegistry(db)
	reg.SetSubjectRootLoaded(true)
	reg.SetConsentMover(st, iss.SubjectFor)
	g := &moveRig{t: t, db: db, reg: reg, st: st, sess: sess, iss: iss}
	// Statements are queued here and sent nowhere.
	box, err := spend.NewOutbox(db, []spend.OutboxTarget{{URL: "https://platform.invalid", Token: "t"}}, nil)
	must(err)
	g.h = spend.New(spend.Config{Store: st, Issuer: iss, SubjectFor: g.subject, Outbox: box,
		Auth: func(r *http.Request) (string, error) { return r.Header.Get("X-Test-User"), nil }})
	for _, id := range []string{"site-a", "site-b"} {
		_, err := reg.RegisterWithID(id, id, []string{"https://" + id + "/cb"}, "", []string{"email"})
		must(err)
	}
	return g
}

func (g *moveRig) subject(userID, appID string) string {
	sector, err := g.reg.SectorOfApp(appID)
	if err != nil {
		return ""
	}
	return g.iss.SubjectFor(userID, sector)
}

func (g *moveRig) ok(err error) {
	g.t.Helper()
	if err != nil {
		g.t.Fatal(err)
	}
}

// grant records a consent as the handler does, with a bound handle.
func (g *moveRig) grant(user, app string) *spend.Consent {
	g.t.Helper()
	c, err := g.st.Grant(user, g.subject(user, app), app, "app.example", "App", 5_000_000,
		spend.HandleProof{Handle: spend.NewHandle(), WalletSig: "sig-" + user, HolderPub: "pub-" + user})
	g.ok(err)
	return c
}

// row is everything stored of a consent and its session but the subject.
func (g *moveRig) row(user, app string) (subject, rest string) {
	g.t.Helper()
	var cap int64
	var host, name, sid, created, updated, handle, sig, pub, expires, seen string
	var revoked, sessRevoked sql.NullString
	g.ok(g.db.QueryRow(`SELECT c.app_subject, c.app_host, c.app_name, c.cap, c.sid, c.created_at, c.updated_at, c.revoked_at,
		c.ledger_handle, c.wallet_sig, c.holder_pub, s.expires_at, s.last_seen_at, s.revoked_at
		FROM spend_consents c JOIN sessions s ON s.sid = c.sid WHERE c.user_id = ? AND c.app_id = ?`, user, app).
		Scan(&subject, &host, &name, &cap, &sid, &created, &updated, &revoked, &handle, &sig, &pub, &expires, &seen, &sessRevoked))
	return subject, fmt.Sprint(host, name, cap, sid, created, updated, revoked, handle, sig, pub, expires, seen, sessRevoked)
}

// usable checks a consent is found by `subject` and by no other named one.
func (g *moveRig) usable(user, app, subject string, not ...string) {
	g.t.Helper()
	c, err := g.st.GetBySubject(subject, app)
	if err != nil || c.UserID != user {
		g.t.Fatalf("%s at %.4s: not found by its subject: %v", user, app, err)
	}
	for _, s := range not {
		if _, err := g.st.GetBySubject(s, app); !errors.Is(err, spend.ErrNotFound) {
			g.t.Fatalf("%s at %.4s: still found by an old subject (%v)", user, app, err)
		}
		if _, ok := g.h.ConsentAccount(s, app); ok || g.h.HasConsent(s, app) {
			g.t.Fatalf("%s at %.4s: an old subject still names the account", user, app)
		}
	}
}

func (g *moveRig) own(user, client string) string {
	return g.iss.SubjectFor(user, tokens.SectorOnSubjectRoot(client))
}

func TestAConsentFollowsItsAppToAClientAndBack(t *testing.T) {
	g := newMoveRig(t)
	g.ok(g.reg.GiveOwnSector("site-a"))
	g.grant("alice", appOne)
	g.grant("bob", appOne)
	g.grant("alice", appTwo) // another app of the same person
	_, before := g.row("alice", appOne)
	otherSub, other := g.row("alice", appTwo)
	g.usable("alice", appOne, "alice")

	for i := 0; i < 2; i++ { // the same change twice
		g.ok(g.reg.SetAppIDs("site-a", []string{appOne}))
		g.usable("alice", appOne, g.own("alice", "site-a"), "alice")
		g.usable("bob", appOne, g.own("bob", "site-a"), "bob")
	}
	if _, after := g.row("alice", appOne); after != before {
		t.Fatalf("more than the subject changed:\n%s\n%s", before, after)
	}
	if sub, rest := g.row("alice", appTwo); sub != otherSub || rest != other {
		t.Fatal("another app's consent changed")
	}

	g.ok(g.reg.SetAppIDs("site-a", nil))
	g.usable("alice", appOne, "alice", g.own("alice", "site-a"))
	if _, after := g.row("alice", appOne); after != before {
		t.Fatal("more than the subject changed on the way back")
	}
	if n := g.outbox(); n != 0 {
		t.Fatalf("%d ledger statement(s) queued by a move", n)
	}
}

// outbox counts queued ledger statements.
func (g *moveRig) outbox() (n int) {
	g.t.Helper()
	g.ok(g.db.QueryRow(`SELECT COUNT(*) FROM ledger_outbox`).Scan(&n))
	return n
}

func TestAConsentFollowsItsAppBetweenClients(t *testing.T) {
	g := newMoveRig(t)
	g.ok(g.reg.GiveOwnSector("site-a"))
	g.ok(g.reg.GiveOwnSector("site-b"))
	g.ok(g.reg.SetAppIDs("site-a", []string{appOne, appTwo}))
	g.grant("alice", appOne)
	inA, inB := g.own("alice", "site-a"), g.own("alice", "site-b")

	// Not while the first client still stands for it.
	if err := g.reg.SetAppIDs("site-b", []string{appOne, appThree}); !errors.Is(err, clients.ErrAppClaimedTwice) {
		t.Fatalf("a second claim: %v", err)
	}
	if got := g.reg.AppIDsOf("site-b"); len(got) != 0 {
		t.Fatalf("a refused change was written: %v", got)
	}
	g.usable("alice", appOne, inA, inB)

	g.ok(g.reg.SetAppIDs("site-a", []string{appTwo}))
	g.ok(g.reg.SetAppIDs("site-b", []string{appOne}))
	g.usable("alice", appOne, inB, inA, "alice")
}

func TestASectorChangeMovesEveryAppOfTheClient(t *testing.T) {
	g := newMoveRig(t)
	g.ok(g.reg.SetAppIDs("site-a", []string{appOne, appTwo}))
	for _, app := range []string{appOne, appTwo, appThree} {
		g.grant("alice", app)
	}
	mode := func(body string) (int, map[string]any) {
		req := httptest.NewRequest("POST", "/clients/site-a/subject", strings.NewReader(body))
		req.SetPathValue("id", "site-a")
		req.Header.Set("Authorization", "Bearer admin")
		rec := httptest.NewRecorder()
		clients.HandleSetSubjectMode(g.reg, "admin")(rec, req)
		var out map[string]any
		_ = json.NewDecoder(rec.Body).Decode(&out)
		return rec.Code, out
	}
	var logged bytes.Buffer
	log.SetOutput(&logged)
	defer log.SetOutput(os.Stderr)

	code, out := mode(`{"mode":"own"}`)
	if code != 200 || out["consents_moved"] != float64(2) {
		t.Fatalf("own: %d %v", code, out)
	}
	inA := g.own("alice", "site-a")
	g.usable("alice", appOne, inA, "alice")
	g.usable("alice", appTwo, inA, "alice")
	g.usable("alice", appThree, "alice", inA)
	if code, _ := mode(`{"mode":"own"}`); code != http.StatusConflict {
		t.Fatalf("own twice: %d", code)
	}

	code, out = mode(`{"mode":"legacy-shared","rekey":true}`)
	if code != 200 || out["consents_moved"] != float64(2) {
		t.Fatalf("shared: %d %v", code, out)
	}
	g.usable("alice", appOne, "alice", inA)
	if code, out = mode(`{"mode":"legacy-shared"}`); code != 200 || out["consents_moved"] != float64(0) {
		t.Fatalf("shared twice: %d %v", code, out)
	}
	if s := logged.String(); s == "" || strings.Contains(s, "alice") || strings.Contains(s, inA) {
		t.Fatalf("the log names more than counts, or nothing: %q", s)
	}
}

func TestOnlyLiveConsentsMove(t *testing.T) {
	g := newMoveRig(t)
	g.ok(g.reg.GiveOwnSector("site-a"))
	g.grant("live", appOne)
	g.grant("withdrawn", appOne)
	g.ok(g.st.Revoke("withdrawn", appOne))
	ended := g.grant("ended", appOne)
	g.ok(g.sess.Revoke(ended.SID))
	old := g.grant("expired", appOne)
	if _, err := g.db.Exec(`UPDATE sessions SET expires_at = ? WHERE sid = ?`, time.Now().Add(-time.Minute).UTC(), old.SID); err != nil {
		t.Fatal(err)
	}
	was := map[string][2]string{}
	for _, u := range []string{"withdrawn", "ended", "expired"} {
		s, r := g.row(u, appOne)
		was[u] = [2]string{s, r}
	}
	g.ok(g.reg.SetAppIDs("site-a", []string{appOne}))
	g.usable("live", appOne, g.own("live", "site-a"), "live")
	for u, w := range was {
		if s, r := g.row(u, appOne); s != w[0] || r != w[1] {
			t.Errorf("%s: the row changed", u)
		}
		for _, s := range []string{u, g.own(u, "site-a")} {
			if _, err := g.st.GetBySubject(s, appOne); err == nil {
				t.Errorf("%s: a dead consent is usable", u)
			}
		}
		// Granted again, it is under the subject of now.
		g.grant(u, appOne)
		g.usable(u, appOne, g.own(u, "site-a"), u)
	}
}

// One consent that cannot be written undoes all of it, the client included.
func TestAMoveIsAllOrNothing(t *testing.T) {
	for name, breakIt := range map[string]func(g *moveRig){
		"the second row fails": func(g *moveRig) {
			_, err := g.db.Exec(`CREATE TRIGGER no BEFORE UPDATE OF app_subject ON spend_consents
				WHEN OLD.user_id = 'bob' BEGIN SELECT RAISE(ABORT, 'refused'); END`)
			g.ok(err)
		},
		"the subject is taken": func(g *moveRig) {
			c, err := g.st.Grant("zoe", g.own("bob", "site-a"), appOne, "h", "n", 1, spend.HandleProof{})
			g.ok(err)
			g.ok(g.st.Revoke("zoe", c.AppID))
		},
		"no subject for one": func(g *moveRig) {
			g.reg.SetConsentMover(g.st, func(user, sector string) string {
				if user == "bob" {
					return ""
				}
				return g.iss.SubjectFor(user, sector)
			})
		},
	} {
		t.Run(name, func(t *testing.T) {
			g := newMoveRig(t)
			g.grant("alice", appOne)
			g.grant("bob", appOne)
			breakIt(g)
			check := func(what string, err error) {
				t.Helper()
				if err == nil {
					t.Fatalf("%s: no error", what)
				}
				if strings.Contains(err.Error(), "bob") || strings.Contains(err.Error(), g.own("bob", "site-a")) {
					t.Fatalf("%s: the error names the person: %v", what, err)
				}
				g.usable("alice", appOne, "alice", g.own("alice", "site-a"))
				g.usable("bob", appOne, "bob")
			}
			// By the client's apps.
			g.ok(g.reg.GiveOwnSector("site-a"))
			check("apps", g.reg.SetAppIDs("site-a", []string{appOne}))
			if got := g.reg.AppIDsOf("site-a"); len(got) != 0 {
				t.Fatalf("the client changed: %v", got)
			}
			// By the client's subjects.
			if _, err := g.db.Exec(`UPDATE clients SET sector = '', app_ids = ? WHERE client_id = 'site-a'`, appOne); err != nil {
				t.Fatal(err)
			}
			check("sector", g.reg.GiveOwnSector("site-a"))
			if s := g.reg.SectorOf("site-a"); s != "" {
				t.Fatalf("the client changed: %q", s)
			}
		})
	}
}

// Two clients for one app, written before that was refused: nothing that
// leaves it so is accepted, and ending it puts the consents right.
func TestAnAppClaimedTwice(t *testing.T) {
	g := newMoveRig(t)
	g.grant("alice", appOne)
	if _, err := g.db.Exec(`UPDATE clients SET app_ids = ? WHERE client_id IN ('site-a', 'site-b')`, appOne+","+appOne); err != nil {
		t.Fatal(err)
	}
	if err := g.reg.GiveOwnSector("site-a"); !errors.Is(err, clients.ErrAppClaimedTwice) || g.reg.SectorOf("site-a") != "" {
		t.Fatalf("sector: %v", err)
	}
	if err := g.reg.SetAppIDs("site-a", []string{appOne, appTwo}); !errors.Is(err, clients.ErrAppClaimedTwice) {
		t.Fatalf("apps: %v", err)
	}
	if _, err := g.reg.SectorOfApp(appOne); !errors.Is(err, clients.ErrAppClaimedTwice) {
		t.Fatalf("the app's sector: %v", err)
	}
	// A new consent is refused with a sentence that names no client.
	ask := func() (int, string) {
		req := httptest.NewRequest("POST", "/spend/consents", strings.NewReader(`{"app_id":"`+appOne+`","cap":5,"app_host":"h","app_name":"n"}`))
		req.Header.Set("X-Test-User", "carol")
		rec := httptest.NewRecorder()
		g.h.HandleGrantConsent(rec, req)
		return rec.Code, rec.Body.String()
	}
	if code, body := ask(); code != http.StatusConflict || !strings.Contains(body, "cannot be allowed to spend") ||
		strings.Contains(body, "site-") || strings.Contains(body, "carol") {
		t.Fatalf("a consent for an app claimed twice: %d %s", code, body)
	}
	g.ok(g.reg.SetAppIDs("site-b", nil))
	if code, body := ask(); code != http.StatusOK {
		t.Fatalf("a consent once one client stands for it: %d %s", code, body)
	}
	g.ok(g.reg.GiveOwnSector("site-a"))
	g.usable("alice", appOne, g.own("alice", "site-a"), "alice")

	// Whichever of the two stays, and whichever subject was used before.
	for _, stays := range []string{"site-a", "site-b"} {
		g := newMoveRig(t)
		g.ok(g.reg.GiveOwnSector("site-a"))
		g.ok(g.reg.GiveOwnSector("site-b"))
		leaves := map[string]string{"site-a": "site-b", "site-b": "site-a"}[stays]
		if _, err := g.st.Grant("alice", g.own("alice", leaves), appOne, "h", "n", 1, spend.HandleProof{}); err != nil {
			t.Fatal(err)
		}
		if _, err := g.db.Exec(`UPDATE clients SET app_ids = ? WHERE client_id IN ('site-a', 'site-b')`, appOne); err != nil {
			t.Fatal(err)
		}
		g.ok(g.reg.SetAppIDs(leaves, nil))
		g.usable("alice", appOne, g.own("alice", stays), g.own("alice", leaves))
	}
	if err := g.reg.SetAppIDs("nobody", []string{appThree}); err == nil {
		t.Fatal("an unknown client was accepted")
	}
}

// during runs a function while a change holds the subjects, after the
// consents have moved and before it commits.
type during struct {
	*spend.Store
	f func()
}

func (d during) MoveConsents(tx *sql.Tx, appID string, s func(string) string) (int, error) {
	n, err := d.Store.MoveConsents(tx, appID, s)
	d.f()
	return n, err
}

// A grant that arrives while an app's subjects change waits for it, and is
// written under the new subject.
func TestAGrantDuringAMove(t *testing.T) {
	g := newMoveRig(t)
	g.ok(g.reg.GiveOwnSector("site-a"))
	g.grant("alice", appOne)
	done := make(chan int, 1)
	g.reg.SetConsentMover(during{g.st, func() {
		started := make(chan struct{})
		go func() {
			body := `{"app_id":"` + appOne + `","cap":5,"app_host":"h","app_name":"n"}`
			req := httptest.NewRequest("POST", "/spend/consents", strings.NewReader(body))
			req.Header.Set("X-Test-User", "carol")
			rec := httptest.NewRecorder()
			close(started)
			g.h.HandleGrantConsent(rec, req)
			done <- rec.Code
		}()
		<-started
		select {
		case code := <-done:
			t.Errorf("a grant finished during the change: %d", code)
			done <- code
		case <-time.After(150 * time.Millisecond):
		}
	}}, g.iss.SubjectFor)
	g.ok(g.reg.SetAppIDs("site-a", []string{appOne}))
	select {
	case code := <-done:
		if code != http.StatusOK {
			t.Fatalf("grant: %d", code)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the grant never finished")
	}
	g.usable("carol", appOne, g.own("carol", "site-a"), "carol")
	g.usable("alice", appOne, g.own("alice", "site-a"), "alice")
}
