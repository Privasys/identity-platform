// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package exportrole

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/Privasys/idp/internal/store"
)

const (
	aud = "privasys-platform"
	app = "0123456789abcdef0123456789abcdef"
)

type rig struct {
	t   *testing.T
	db  *store.DB
	s   *Store
	out *Outbox

	mu   sync.Mutex
	sent []map[string]any
	auth []string
}

// newRig: owner holds the key owner role; coowner, admin, alice, bob and carol
// are on the team; stranger is not.
func newRig(t *testing.T) *rig {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "idp.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	g := &rig{t: t, db: db}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != EventsPath {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		b, _ := io.ReadAll(r.Body)
		var m map[string]any
		_ = json.Unmarshal(b, &m)
		g.mu.Lock()
		g.sent = append(g.sent, m)
		g.auth = append(g.auth, r.Header.Get("Authorization"))
		g.mu.Unlock()
		w.WriteHeader(http.StatusAccepted)
	}))
	t.Cleanup(srv.Close)
	g.out, err = NewOutbox(db, map[string]Target{aud: {URL: srv.URL}}, func(a string) (string, error) { return "events-token-for-" + a, nil }, nil)
	if err != nil {
		t.Fatal(err)
	}
	if g.s, err = New(db, g.out); err != nil {
		t.Fatal(err)
	}
	for _, u := range []string{"owner", "coowner", "admin", "alice", "bob", "carol", "stranger"} {
		if err := db.EnsureUser(u); err != nil {
			t.Fatal(err)
		}
	}
	g.role("owner", Role(aud, app, KeyOwnerTier))
	g.role("owner", Role(aud, app, "owner"))
	g.role("coowner", Role(aud, app, "owner"))
	g.role("admin", Role(aud, app, "admin"))
	for _, u := range []string{"alice", "bob", "carol"} {
		g.role(u, Role(aud, app, "admin"))
	}
	return g
}

func (g *rig) role(user, role string) {
	if err := g.db.GrantRole(user, role, "test"); err != nil {
		g.t.Fatal(err)
	}
}

func (g *rig) holds(user string) bool {
	return g.s.isHolder(g.db, aud, app, user)
}

// grant runs a whole grant: started by granter, approved by their card.
func (g *rig) grant(granter, grantee string) {
	g.t.Helper()
	gr, err := g.s.Start(aud, app, "Example app", granter, grantee)
	if err != nil {
		g.t.Fatalf("start %s→%s: %v", granter, grantee, err)
	}
	if _, err := g.s.Complete(gr.ID, granter, "approve"); err != nil {
		g.t.Fatalf("complete %s→%s: %v", granter, grantee, err)
	}
}

func (g *rig) chain() []Event {
	l, err := g.s.List(aud, app, "owner")
	if err != nil {
		g.t.Fatal(err)
	}
	return l.Chain
}

func TestOnlyTheKeyOwnerOrAHolderMayStartAGrant(t *testing.T) {
	g := newRig(t)
	for _, who := range []string{"admin", "coowner", "stranger", "alice"} {
		if _, err := g.s.Start(aud, app, "", who, "bob"); !errors.Is(err, ErrForbidden) {
			t.Errorf("%s started a grant: %v", who, err)
		}
	}
	gr, err := g.s.Start(aud, app, "", "owner", "alice")
	if err != nil {
		t.Fatal(err)
	}
	if g.holds("alice") {
		t.Fatal("a started grant gives nothing before the card answers")
	}
	if _, err := g.s.Complete(gr.ID, "owner", "approve"); err != nil || !g.holds("alice") {
		t.Fatalf("complete: %v", err)
	}
	// Now a holder, alice may grant in turn.
	g.grant("alice", "bob")
	if !g.holds("bob") {
		t.Fatal("a holder's grant")
	}
	// A co-owner who is not the key owner still may not, unless they hold the role.
	if _, err := g.s.Start(aud, app, "", "coowner", "carol"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("co-owner: %v", err)
	}
}

func TestAGrantStaysInsideTheAppsTeam(t *testing.T) {
	g := newRig(t)
	if _, err := g.s.Start(aud, app, "", "owner", "stranger"); !errors.Is(err, ErrBadRequest) {
		t.Fatalf("outside the team: %v", err)
	}
	if _, err := g.s.Start(aud, app, "", "owner", "owner"); !errors.Is(err, ErrBadRequest) {
		t.Fatalf("to oneself: %v", err)
	}
	g.grant("owner", "alice")
	if _, err := g.s.Start(aud, app, "", "owner", "alice"); !errors.Is(err, ErrConflict) {
		t.Fatalf("twice: %v", err)
	}
	// Another app's roles count for nothing here.
	other := "fedcba9876543210fedcba9876543210"
	g.role("stranger", Role(aud, other, "admin"))
	if _, err := g.s.Start(aud, app, "", "owner", "stranger"); !errors.Is(err, ErrBadRequest) {
		t.Fatalf("another app's team: %v", err)
	}
	for _, bad := range []string{"0123", "0123456789ABCDEF0123456789ABCDEF", app + "x"} {
		if _, err := g.s.Start(aud, bad, "", "owner", "alice"); !errors.Is(err, ErrBadRequest) {
			t.Errorf("app id %q: %v", bad, err)
		}
	}
}

func TestTheCardAnswersOnceAndChecksAuthorityAgain(t *testing.T) {
	g := newRig(t)
	g.grant("owner", "alice")
	gr, err := g.s.Start(aud, app, "", "alice", "bob")
	if err != nil {
		t.Fatal(err)
	}
	// Only the granter's card answers.
	if _, err := g.s.Complete(gr.ID, "owner", "approve"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("another person's card: %v", err)
	}
	// alice loses the role before her card answers.
	if _, err := g.s.Remove(aud, app, "owner", "alice", false); err != nil {
		t.Fatal(err)
	}
	if _, err := g.s.Complete(gr.ID, "alice", "approve"); !errors.Is(err, ErrForbidden) || g.holds("bob") {
		t.Fatalf("authority lost: %v", err)
	}
	// A decline is recorded, and answers once.
	gr, _ = g.s.Start(aud, app, "", "owner", "bob")
	if out, err := g.s.Complete(gr.ID, "owner", "decline"); err != nil || out.Status != "declined" || g.holds("bob") {
		t.Fatalf("decline: %v", err)
	}
	if _, err := g.s.Complete(gr.ID, "owner", "approve"); !errors.Is(err, ErrAnswered) {
		t.Fatalf("answered twice: %v", err)
	}
}

func TestALapsedGrantExpiresAndIsRecorded(t *testing.T) {
	g := newRig(t)
	gr, _ := g.s.Start(aud, app, "", "owner", "alice")
	g.s.now = func() time.Time { return time.Now().Add(GrantWindow + time.Minute) }
	if _, err := g.s.Complete(gr.ID, "owner", "approve"); !errors.Is(err, ErrExpired) || g.holds("alice") {
		t.Fatalf("lapsed: %v", err)
	}
	g.s.Sweep()
	if got, _ := g.s.Get(gr.ID, "owner"); got.Status != "expired" {
		t.Fatalf("status %s", got.Status)
	}
	c := g.chain()
	if len(c) != 1 || c[0].Event != "expired" || c[0].GranteeSub != "alice" || c[0].GrantID != gr.ID {
		t.Fatalf("chain: %+v", c)
	}
}

func TestRemovalFollowsTheGrantChain(t *testing.T) {
	g := newRig(t)
	g.grant("owner", "alice")
	g.grant("alice", "bob")
	g.grant("owner", "carol")
	// A holder removes only the holders they granted, and themselves.
	if _, err := g.s.Remove(aud, app, "bob", "carol", false); !errors.Is(err, ErrForbidden) {
		t.Fatalf("bob removed carol: %v", err)
	}
	if _, err := g.s.Remove(aud, app, "alice", "carol", false); !errors.Is(err, ErrForbidden) {
		t.Fatalf("alice removed carol: %v", err)
	}
	if _, err := g.s.Remove(aud, app, "admin", "alice", false); !errors.Is(err, ErrForbidden) {
		t.Fatalf("an admin removed alice: %v", err)
	}
	if _, err := g.s.Remove(aud, app, "alice", "bob", true); !errors.Is(err, ErrForbidden) {
		t.Fatalf("a holder used the owner's cascade: %v", err)
	}
	if _, err := g.s.Remove(aud, app, "alice", "bob", false); err != nil || g.holds("bob") {
		t.Fatalf("alice removed bob: %v", err)
	}
	if _, err := g.s.Remove(aud, app, "carol", "carol", false); err != nil || g.holds("carol") {
		t.Fatalf("carol removed herself: %v", err)
	}
	// No cascade by default: bob stays when the owner removes alice.
	g.grant("alice", "bob")
	if _, err := g.s.Remove(aud, app, "owner", "alice", false); err != nil || g.holds("alice") || !g.holds("bob") {
		t.Fatalf("owner removed alice: %v", err)
	}
	// The owner's cascade takes alice's grantees too.
	if _, err := g.s.Remove(aud, app, "owner", "bob", false); err != nil {
		t.Fatal(err)
	}
	g.grant("owner", "alice")
	g.grant("alice", "carol")
	g.grant("carol", "bob")
	removed, err := g.s.Remove(aud, app, "owner", "alice", true)
	if err != nil || len(removed) != 3 || g.holds("alice") || g.holds("carol") || g.holds("bob") {
		t.Fatalf("cascade: %v %v", removed, err)
	}
	// Nothing names the owner's own export: the owner is no holder to remove.
	if _, err := g.s.Remove(aud, app, "owner", "owner", false); !errors.Is(err, ErrNotFound) {
		t.Fatalf("the owner's export: %v", err)
	}
}

func TestTheOwnerSeesEveryHolderAndTheChain(t *testing.T) {
	g := newRig(t)
	g.grant("owner", "alice")
	g.grant("alice", "bob")
	l, err := g.s.List(aud, app, "owner")
	if err != nil || len(l.Holders) != 2 || len(l.Chain) != 2 {
		t.Fatalf("owner: %+v %v", l, err)
	}
	if l.Holders[1].UserID != "bob" || l.Holders[1].GrantedBy != "alice" {
		t.Fatalf("granter shown: %+v", l.Holders)
	}
	l, err = g.s.List(aud, app, "alice")
	if err != nil || len(l.Holders) != 1 || l.Holders[0].UserID != "bob" || l.Chain != nil {
		t.Fatalf("holder: %+v %v", l, err)
	}
	for _, who := range []string{"admin", "coowner", "stranger"} {
		if _, err := g.s.List(aud, app, who); !errors.Is(err, ErrForbidden) {
			t.Errorf("%s listed: %v", who, err)
		}
	}
}

func TestAnOperatorRemovalIsInTheChain(t *testing.T) {
	g := newRig(t)
	g.grant("owner", "alice")
	if _, err := g.db.RevokeRole("alice", Role(aud, app, ExporterTier)); err != nil {
		t.Fatal(err)
	}
	g.s.OperatorRemoved("alice", Role(aud, app, ExporterTier))
	c := g.chain()
	if last := c[len(c)-1]; last.Event != "removed" || last.ActorSub != OperatorActor || last.GranteeSub != "alice" {
		t.Fatalf("chain: %+v", c)
	}
	if l, _ := g.s.List(aud, app, "owner"); len(l.Holders) != 0 {
		t.Fatalf("holders: %+v", l.Holders)
	}
}

func TestEveryChangeIsSentToTheControlPlane(t *testing.T) {
	g := newRig(t)
	g.grant("owner", "alice")
	g.grant("alice", "bob")
	gr, _ := g.s.Start(aud, app, "", "owner", "carol")
	_, _ = g.s.Complete(gr.ID, "owner", "decline")
	_, _ = g.s.Remove(aud, app, "alice", "bob", false)
	if n := g.out.DeliverPending(context.Background()); n != 4 {
		t.Fatalf("delivered %d", n)
	}
	want := []struct{ event, grantee, actor string }{
		{"granted", "alice", "owner"}, {"granted", "bob", "alice"}, {"declined", "carol", "owner"}, {"removed", "bob", "alice"},
	}
	for i, w := range want {
		m := g.sent[i]
		if m["event"] != w.event || m["grantee_sub"] != w.grantee || m["actor_sub"] != w.actor || m["app_id"] != app || m["at"] == nil {
			t.Errorf("event %d: %v", i, m)
		}
		if g.auth[i] != "Bearer events-token-for-"+aud {
			t.Errorf("event %d sent with %q", i, g.auth[i])
		}
	}
	if g.out.Pending() != 0 || g.out.DeliverPending(context.Background()) != 0 {
		t.Fatal("sent twice")
	}
}

func TestANoticeWaitsForTheControlPlane(t *testing.T) {
	g := newRig(t)
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusBadGateway) }))
	defer down.Close()
	g.out.targets[aud] = Target{URL: down.URL}
	g.grant("owner", "alice")
	if n := g.out.DeliverPending(context.Background()); n != 0 || g.out.Pending() != 1 {
		t.Fatalf("delivered %d, pending %d", n, g.out.Pending())
	}
	// The grant itself was not held up.
	if !g.holds("alice") {
		t.Fatal("grant held up by the notice")
	}
}

func TestTheRoleRidesOnlyItsOwnAudience(t *testing.T) {
	g := newRig(t)
	g.grant("owner", "alice")
	roles, err := g.db.GetRoles("alice")
	if err != nil {
		t.Fatal(err)
	}
	want := Role(aud, app, ExporterTier)
	found := false
	for _, r := range roles {
		if r == want {
			found = true
		}
	}
	if !found {
		t.Fatalf("roles %v", roles)
	}
	if a, id, ok := IsExporterRole(want); !ok || a != aud || id != app {
		t.Fatal("IsExporterRole")
	}
	if _, _, ok := IsExporterRole(Role(aud, app, "approver")); ok {
		t.Fatal("approver is no export role")
	}
}
