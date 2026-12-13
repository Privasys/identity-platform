// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package fido2

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/Privasys/idp/internal/accountfp"
	"github.com/Privasys/idp/internal/exportrole"
)

type pendingItem struct {
	Grantee      string `json:"grantee"`
	GranteeName  string `json:"grantee_name"`
	GranteeShort string `json:"grantee_short"`
	AccountFP    string `json:"account_fp"`
	Lookalike    bool   `json:"lookalike"`
}

func pendingItems(t *testing.T, g *roleGrantRig, user string) []pendingItem {
	t.Helper()
	var out struct {
		Grants []pendingItem `json:"grants"`
	}
	if err := json.Unmarshal([]byte(httpGet(g.grants.HandlePending, user)), &out); err != nil {
		t.Fatal(err)
	}
	return out.Grants
}

func TestAVersion2CardSignsTheGranteesFingerprint(t *testing.T) {
	g := newRoleGrantRig(t)
	gr, err := g.s.Start(rgAud, rgApp, "Example app", "holder", "alice")
	if err != nil {
		t.Fatal(err)
	}
	want := g.grants.fp.Of(accountfp.AppTeam(rgAud, rgApp), "alice")
	items := pendingItems(t, g, "holder")
	if len(items) != 1 || items[0].AccountFP != want || !accountfp.Valid(items[0].AccountFP) {
		t.Fatalf("pending: %+v", items)
	}
	if items[0].Lookalike {
		t.Fatal("a lone Alice is flagged")
	}

	code, begin := g.call(g.grants.HandleBegin, "holder", gr.ID, map[string]string{"decision": "approve", "display": "v2"})
	if code != http.StatusOK || begin["account_fp"] != want || begin["display"] != "v2" {
		t.Fatalf("begin: %d %v", code, begin)
	}
	display := roleGrantDisplayV2("Example app", "Alice Example", want)
	if begin["display_digest"] != fmt.Sprintf("%x", display) {
		t.Fatal("the version 2 digest does not cover the fingerprint")
	}
	full, _ := g.s.Get(gr.ID, "holder")
	binding := roleGrantBinding(full, display, "approve", int64(begin["expires_at"].(float64)))
	if begin["options"].(map[string]any)["publicKey"].(map[string]any)["challenge"] != base64.RawURLEncoding.EncodeToString(binding[:]) {
		t.Fatal("the challenge is not the version 2 binding")
	}
}

// Version 1, which named the grantee by the start of a raw id its holder
// chose, is refused: a wallet that does not ask for version 2 is told to
// update, and nothing is begun.
func TestVersion1IsRefused(t *testing.T) {
	g := newRoleGrantRig(t)
	gr, err := g.s.Start(rgAud, rgApp, "Example app", "holder", "alice")
	if err != nil {
		t.Fatal(err)
	}
	for _, body := range []map[string]string{
		{"decision": "approve"},
		{"decision": "approve", "display": "v1"},
		{"decision": "decline", "display": ""},
	} {
		code, out := g.call(g.grants.HandleBegin, "holder", gr.ID, body)
		if code != http.StatusUpgradeRequired || out["reason"] != "update_wallet" || out["options"] != nil {
			t.Fatalf("%v: %d %v", body, code, out)
		}
	}
	if full, _ := g.s.Get(gr.ID, "holder"); full.Status != "pending" {
		t.Fatalf("a refused begin changed the grant: %s", full.Status)
	}
}

// A person with no name shows as "member" and the fingerprint's ends, never
// part of their raw id.
func TestANamelessMemberShowsTheFingerprintNotTheID(t *testing.T) {
	g := newRoleGrantRig(t)
	if _, err := g.s.Start(rgAud, rgApp, "Example app", "holder", "admin"); err != nil {
		t.Fatal(err)
	}
	items := pendingItems(t, g, "holder")
	if len(items) != 1 {
		t.Fatal(items)
	}
	short := accountfp.Short(g.grants.fp.Of(accountfp.AppTeam(rgAud, rgApp), "admin"))
	if items[0].GranteeName != "member "+short {
		t.Fatalf("name: %q", items[0].GranteeName)
	}
}

func TestALookalikeNameOnTheTeamIsFlagged(t *testing.T) {
	for name, other := range map[string]string{
		"the same name":      "Alice Example",
		"another case":       "ALICE EXAMPLE",
		"a zero-width space": "Alice​ Example",
		"a direction mark":   "‏Alice Example",
		"other spacing":      "Alice   Example",
	} {
		t.Run(name, func(t *testing.T) {
			g := newRoleGrantRig(t)
			if _, err := g.db.Exec(`INSERT INTO users (user_id) VALUES ('mallory')`); err != nil {
				t.Fatal(err)
			}
			_ = g.db.GrantRole("mallory", exportrole.Role(rgAud, rgApp, "admin"), "test")
			if _, err := g.db.Exec(`INSERT INTO user_attributes (user_id, key, value) VALUES ('mallory', 'name', ?)`, other); err != nil {
				t.Fatal(err)
			}
			if _, err := g.s.Start(rgAud, rgApp, "Example app", "holder", "alice"); err != nil {
				t.Fatal(err)
			}
			if items := pendingItems(t, g, "holder"); len(items) != 1 || !items[0].Lookalike {
				t.Fatalf("not flagged: %+v", items)
			}
		})
	}
	// Someone with another name off the team flags nothing.
	g := newRoleGrantRig(t)
	if _, err := g.db.Exec(`INSERT INTO users (user_id) VALUES ('outsider')`); err != nil {
		t.Fatal(err)
	}
	if _, err := g.db.Exec(`INSERT INTO user_attributes (user_id, key, value) VALUES ('outsider', 'name', 'Alice Example')`); err != nil {
		t.Fatal(err)
	}
	if _, err := g.s.Start(rgAud, rgApp, "Example app", "holder", "alice"); err != nil {
		t.Fatal(err)
	}
	if items := pendingItems(t, g, "holder"); items[0].Lookalike {
		t.Fatal("someone outside the team flagged the grant")
	}
}

func TestNormalName(t *testing.T) {
	// "é" composed and decomposed are one name.
	if exportrole.NormalName("René") != exportrole.NormalName("René") {
		t.Fatal("NFC")
	}
	if exportrole.NormalName("Straße") != exportrole.NormalName("STRASSE") {
		t.Fatal("case folding")
	}
	if got := exportrole.NormalName(" A‍⁦b c\t"); got != "abc" {
		t.Fatalf("invisible and space: %q", got)
	}
	if strings.ContainsAny(exportrole.NormalName("a‮b"), "‮") {
		t.Fatal("bidi override kept")
	}
}
