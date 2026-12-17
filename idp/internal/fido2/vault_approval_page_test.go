// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package fido2

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Privasys/idp/internal/tokens"
	"github.com/Privasys/idp/internal/vaultbinding"
)

// An approval the sign-in frame asks for on a page's behalf (AuthFrame.approve)
// is held to that page and its client: only from privasys.id's own frame, for a
// wallet session, from one of the client's pages, for a key of an app the
// client stands for, and one at a time per session. Without page, begin is as
// before.
func TestAnApprovalForAPageIsHeldToItsPageAndClient(t *testing.T) {
	g := newDeregRig(t)
	g.h.ownOrigins = []string{"https://privasys.id"}
	raw, err := os.ReadFile("../vaultbinding/testdata/app_approval_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		AppPolicy struct {
			AppID    string `json:"app_id"`
			Document string `json:"document"`
			Seq      uint64 `json:"seq"`
			Target   string `json:"target"`
		} `json:"app_policy"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	a := v.AppPolicy
	apps := []string{a.AppID}
	g.h.SetPageApprovalResolvers(PageApprovalResolvers{
		ClientOf: func(sid string) (string, bool) { return "drive-client", sid == "sid-1" || sid == "sid-2" },
		OriginOK: func(clientID, origin string) bool {
			return clientID == "drive-client" && origin == "https://drive.example"
		},
		AppsOf: func(string) []string { return apps },
	})
	token := func(sid string, wallet bool) string {
		attrs := map[string]string{}
		if wallet {
			attrs["wallet"] = "true"
		}
		tok, err := g.issuer.IssueAccessTokenAsserted("admin", "privasys-platform", sid, nil, attrs, tokens.Asserted{}, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	type call struct {
		tok, origin string
		page        bool
		fromFrame   bool
	}
	begin := func(c call) *httptest.ResponseRecorder {
		body := map[string]any{
			"operation": string(vaultbinding.BindAppPolicy), "binding_version": 2,
			"handle": "app:" + a.AppID + ":policy", "target": a.Target, "policy_version": a.Seq, "document": a.Document,
		}
		if c.page {
			body["page"] = map[string]string{"origin": c.origin}
		}
		b, _ := json.Marshal(body)
		r := httptest.NewRequest("POST", "/fido2/vault-approval/begin", bytes.NewReader(b))
		r.Header.Set("Authorization", "Bearer "+c.tok)
		if c.fromFrame {
			r.Header.Set("Origin", "https://privasys.id")
			r.Header.Set("Sec-Fetch-Site", "same-origin")
		}
		rec := httptest.NewRecorder()
		g.h.VaultApprovalBegin(g.issuer, "privasys-platform")(rec, r)
		return rec
	}
	ok := call{tok: token("sid-1", true), origin: "https://drive.example", page: true, fromFrame: true}

	for name, c := range map[string]call{
		"not from the frame":       {tok: ok.tok, origin: ok.origin, page: true},
		"not a wallet session":     {tok: token("sid-1", false), origin: ok.origin, page: true, fromFrame: true},
		"another client's page":    {tok: ok.tok, origin: "https://evil.example", page: true, fromFrame: true},
		"a session nobody knows":   {tok: token("sid-9", true), origin: ok.origin, page: true, fromFrame: true},
		"a page that says nothing": {tok: ok.tok, origin: "", page: true, fromFrame: true},
	} {
		if rec := begin(c); rec.Code != http.StatusForbidden {
			t.Errorf("%s: %d %s", name, rec.Code, rec.Body.String())
		}
	}
	// The key of an app the client does not stand for.
	apps = []string{"fedcba9876543210fedcba9876543210"}
	if rec := begin(ok); rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "not one of an app") {
		t.Fatalf("another app's key: %d %s", rec.Code, rec.Body.String())
	}
	apps = []string{a.AppID}

	// Refusals took no slot: the right request goes through, once.
	if rec := begin(ok); rec.Code != http.StatusOK {
		t.Fatalf("the page's own approval: %d %s", rec.Code, rec.Body.String())
	}
	if rec := begin(ok); rec.Code != http.StatusConflict {
		t.Fatalf("a second one at once: %d %s", rec.Code, rec.Body.String())
	}
	// Another session of the same client is not held up.
	if rec := begin(call{tok: token("sid-2", true), origin: ok.origin, page: true, fromFrame: true}); rec.Code != http.StatusOK {
		t.Fatalf("another session: %d %s", rec.Code, rec.Body.String())
	}
	// Without page, begin is as it was.
	if rec := begin(call{tok: token("sid-1", false)}); rec.Code != http.StatusOK {
		t.Fatalf("a direct begin: %d %s", rec.Code, rec.Body.String())
	}
}
