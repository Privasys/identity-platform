// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package fido2

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fxamacker/cbor/v2"

	"github.com/Privasys/idp/internal/accountfp"
	"github.com/Privasys/idp/internal/exportrole"
	"github.com/Privasys/idp/internal/store"
)

const (
	rgAud = "privasys-platform"
	rgApp = "0123456789abcdef0123456789abcdef"
)

type roleGrantRig struct {
	*formRig
	db     *store.DB
	s      *exportrole.Store
	grants *RoleGrants
}

// newRoleGrantRig: "holder" owns the app's key and has a passkey; "alice" is
// on the team.
func newRoleGrantRig(t *testing.T) *roleGrantRig {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "idp.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	h, err := NewHandler(Config{RPID: "privasys.id", RPDisplayName: "Privasys", RPOrigins: []string{"https://privasys.id"}, DB: db})
	if err != nil {
		t.Fatal(err)
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	credID := []byte("credential-1")
	cose, _ := cbor.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: pad32(key.X.Bytes()), -3: pad32(key.Y.Bytes())})
	for _, u := range []string{"holder", "alice", "admin"} {
		if err := db.EnsureUser(u); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.Exec(`INSERT INTO credentials (credential_id, user_id, public_key, aaguid, sign_count, attestation_type, device_tag)
		VALUES (?, 'holder', ?, '', 0, 'none', '')`, base64.RawURLEncoding.EncodeToString(credID), cose); err != nil {
		t.Fatal(err)
	}
	_ = db.GrantRole("holder", exportrole.Role(rgAud, rgApp, exportrole.KeyOwnerTier), "test")
	_ = db.GrantRole("alice", exportrole.Role(rgAud, rgApp, "admin"), "test")
	_ = db.GrantRole("admin", exportrole.Role(rgAud, rgApp, "admin"), "test")
	if _, err := db.Exec(`INSERT INTO user_attributes (user_id, key, value) VALUES ('alice', 'name', 'Alice Example')`); err != nil {
		t.Fatal(err)
	}
	s, err := exportrole.New(db, nil)
	if err != nil {
		t.Fatal(err)
	}
	auth := func(w http.ResponseWriter, r *http.Request) string {
		if u := r.Header.Get("X-Test-User"); u != "" {
			return u
		}
		w.WriteHeader(http.StatusUnauthorized)
		return ""
	}
	return &roleGrantRig{formRig: &formRig{t: t, key: key, credID: credID}, db: db, s: s, grants: h.NewRoleGrants(db, s, accountfp.New([]byte("test-fingerprint-key")), auth)}
}

func (g *roleGrantRig) holds(user string) bool {
	roles, _ := g.db.GetRoles(user)
	for _, r := range roles {
		if r == exportrole.Role(rgAud, rgApp, exportrole.ExporterTier) {
			return true
		}
	}
	return false
}

func TestTheCardIsTheGrantersVerifiedDecisionOnThatGrantOnly(t *testing.T) {
	g := newRoleGrantRig(t)
	gr, err := g.s.Start(rgAud, rgApp, "Example app", "holder", "alice")
	if err != nil {
		t.Fatal(err)
	}

	// The pending list names the identity, the app and the grantee by name.
	rec := httpGet(g.grants.HandlePending, "holder")
	if want := `"grantee_name":"Alice Example"`; !contains(rec, want) || !contains(rec, `"grantee":"alice"`) || !contains(rec, `"user_id":"holder"`) || !contains(rec, gr.ID) {
		t.Fatalf("pending: %s", rec)
	}
	if rec := httpGet(g.grants.HandlePending, "alice"); contains(rec, gr.ID) {
		t.Fatal("another person's pending list shows the grant")
	}

	// Only the granter begins, and only approve or decline.
	if code, _ := g.call(g.grants.HandleBegin, "alice", gr.ID, map[string]string{"decision": "approve", "display": "v2"}); code != http.StatusNotFound {
		t.Fatalf("another person: %d", code)
	}
	if code, _ := g.call(g.grants.HandleBegin, "holder", gr.ID, map[string]string{"decision": "maybe", "display": "v2"}); code != http.StatusBadRequest {
		t.Fatalf("unknown decision: %d", code)
	}
	code, begin := g.call(g.grants.HandleBegin, "holder", gr.ID, map[string]string{"decision": "approve", "display": "v2"})
	if code != http.StatusOK {
		t.Fatalf("begin: %d", code)
	}
	if uv := begin["options"].(map[string]any)["publicKey"].(map[string]any)["userVerification"]; uv != "required" {
		t.Fatalf("user verification: %v", uv)
	}
	if begin["grantee_name"] != "Alice Example" || begin["app_name"] != "Example app" || begin["user_id"] != "holder" {
		t.Fatalf("begin shows: %v", begin)
	}
	// The challenge commits to what the card shows.
	fp := g.grants.fp.Of(accountfp.AppTeam(rgAud, rgApp), "alice")
	if begin["account_fp"] != fp || begin["display"] != "v2" {
		t.Fatalf("fingerprint: %v %v", begin["account_fp"], begin["display"])
	}
	display := roleGrantDisplayV2("Example app", "Alice Example", fp)
	if begin["display_digest"] != fmt.Sprintf("%x", display) {
		t.Fatal("display digest")
	}
	full, _ := g.s.Get(gr.ID, "holder")
	binding := roleGrantBinding(full, display, "approve", int64(begin["expires_at"].(float64)))
	if begin["options"].(map[string]any)["publicKey"].(map[string]any)["challenge"] != base64.RawURLEncoding.EncodeToString(binding[:]) {
		t.Fatal("the challenge is not the grant's binding")
	}

	// A tap without the biometric grants nothing.
	if code, _ := g.call(g.grants.HandleAnswer, "holder", gr.ID, map[string]any{"decision": "approve", "assertion": g.signFlags(begin, 0x01)}); code != http.StatusUnauthorized || g.holds("alice") {
		t.Fatalf("no user verification: %d", code)
	}
	// An answer for another decision than the one begun is refused.
	_, begin = g.call(g.grants.HandleBegin, "holder", gr.ID, map[string]string{"decision": "approve", "display": "v2"})
	if code, _ := g.call(g.grants.HandleAnswer, "holder", gr.ID, map[string]any{"decision": "decline", "assertion": g.sign(begin)}); code != http.StatusBadRequest {
		t.Fatalf("switched decision: %d", code)
	}

	// The real thing.
	_, begin = g.call(g.grants.HandleBegin, "holder", gr.ID, map[string]string{"decision": "approve", "display": "v2"})
	assertion := g.sign(begin)
	code, out := g.call(g.grants.HandleAnswer, "holder", gr.ID, map[string]any{"decision": "approve", "assertion": assertion})
	if code != http.StatusOK || out["status"] != "granted" || !g.holds("alice") {
		t.Fatalf("answer: %d %v", code, out)
	}
	// Once only.
	if code, _ := g.call(g.grants.HandleAnswer, "holder", gr.ID, map[string]any{"decision": "approve", "assertion": assertion}); code != http.StatusBadRequest {
		t.Fatalf("replay: %d", code)
	}
	code, out = g.call(g.grants.HandleBegin, "holder", gr.ID, map[string]string{"decision": "approve", "display": "v2"})
	if code != http.StatusConflict || out["reason"] != "answered" {
		t.Fatalf("begin after answer: %d %v", code, out)
	}
}

func TestTheCardSaysWhenAuthorityWasLost(t *testing.T) {
	g := newRoleGrantRig(t)
	gr, _ := g.s.Start(rgAud, rgApp, "", "holder", "alice")
	_, begin := g.call(g.grants.HandleBegin, "holder", gr.ID, map[string]string{"decision": "approve", "display": "v2"})
	// The control plane moves the key's ownership between begin and answer.
	if _, err := g.db.RevokeRole("holder", exportrole.Role(rgAud, rgApp, exportrole.KeyOwnerTier)); err != nil {
		t.Fatal(err)
	}
	code, out := g.call(g.grants.HandleAnswer, "holder", gr.ID, map[string]any{"decision": "approve", "assertion": g.sign(begin)})
	if code != http.StatusForbidden || out["reason"] != "authority_lost" || g.holds("alice") {
		t.Fatalf("authority lost: %d %v", code, out)
	}
}

func TestADeclineIsSignedAndRecorded(t *testing.T) {
	g := newRoleGrantRig(t)
	gr, _ := g.s.Start(rgAud, rgApp, "", "holder", "alice")
	_, begin := g.call(g.grants.HandleBegin, "holder", gr.ID, map[string]string{"decision": "decline", "display": "v2"})
	code, out := g.call(g.grants.HandleAnswer, "holder", gr.ID, map[string]any{"decision": "decline", "assertion": g.sign(begin)})
	if code != http.StatusOK || out["status"] != "declined" || g.holds("alice") {
		t.Fatalf("decline: %d %v", code, out)
	}
}

func TestTheRoleGrantBindingCommitsToEveryField(t *testing.T) {
	base := &exportrole.Grant{ID: "g1", Audience: rgAud, AppID: rgApp, Grantee: "alice", Granter: "holder"}
	d := roleGrantDisplayV2("App", "Alice", "1a2b3c4d")
	ref := roleGrantBinding(base, d, "approve", 100)
	variants := []func() [32]byte{
		func() [32]byte { c := *base; c.ID = "g2"; return roleGrantBinding(&c, d, "approve", 100) },
		func() [32]byte {
			c := *base
			c.Audience = "privasys-platform-test"
			return roleGrantBinding(&c, d, "approve", 100)
		},
		func() [32]byte {
			c := *base
			c.AppID = "fedcba9876543210fedcba9876543210"
			return roleGrantBinding(&c, d, "approve", 100)
		},
		func() [32]byte { c := *base; c.Grantee = "bob"; return roleGrantBinding(&c, d, "approve", 100) },
		func() [32]byte { c := *base; c.Granter = "alice"; return roleGrantBinding(&c, d, "approve", 100) },
		func() [32]byte {
			return roleGrantBinding(base, roleGrantDisplayV2("App", "Bob", "1a2b3c4d"), "approve", 100)
		},
		func() [32]byte {
			return roleGrantBinding(base, roleGrantDisplayV2("Other", "Alice", "1a2b3c4d"), "approve", 100)
		},
		func() [32]byte {
			return roleGrantBinding(base, roleGrantDisplayV2("App", "Alice", "9f8e7d6c"), "approve", 100)
		},
		func() [32]byte { return roleGrantBinding(base, d, "decline", 100) },
		func() [32]byte { return roleGrantBinding(base, d, "approve", 101) },
	}
	for i, v := range variants {
		if v() == ref {
			t.Errorf("field %d is not committed", i)
		}
	}
	// Separated from the app approval card's binding.
	if ref == sha256.Sum256([]byte(approvalDomain)) {
		t.Fatal("domain")
	}
}

func httpGet(h http.HandlerFunc, user string) string {
	req := httptest.NewRequest("GET", "/wallet/role-grants/pending", nil)
	req.Header.Set("X-Test-User", user)
	rec := httptest.NewRecorder()
	h(rec, req)
	return rec.Body.String()
}

func contains(s, sub string) bool { return strings.Contains(s, sub) }
