// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package exportrole

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Privasys/idp/internal/accountfp"
)

func fingerprintsAs(t *testing.T, g *rig, caller string, ids []string) (int, map[string]map[string]string) {
	t.Helper()
	h := &Handlers{S: g.s, FP: accountfp.New([]byte("k")), Person: func(w http.ResponseWriter, r *http.Request) (string, string, bool) {
		return caller, aud, true
	}}
	body, _ := json.Marshal(map[string]any{"user_ids": ids})
	r := httptest.NewRequest("POST", "/app-roles/"+app+"/fingerprints", strings.NewReader(string(body)))
	r.SetPathValue("app", app)
	w := httptest.NewRecorder()
	h.Fingerprints(w, r)
	var out struct {
		Fingerprints map[string]map[string]string `json:"fingerprints"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out.Fingerprints
}

func TestATeamMemberGetsTheTeamsFingerprintsOnly(t *testing.T) {
	g := newRig(t)
	code, fps := fingerprintsAs(t, g, "alice", []string{"bob", "owner", "stranger", "bob"})
	if code != http.StatusOK {
		t.Fatalf("status %d", code)
	}
	if _, ok := fps["stranger"]; ok {
		t.Fatal("someone outside the team got a fingerprint")
	}
	want := accountfp.New([]byte("k")).Of(accountfp.AppTeam(aud, app), "bob")
	if fps["bob"]["fingerprint"] != want || fps["bob"]["short"] != accountfp.Short(want) || len(fps) != 2 {
		t.Fatalf("answer: %v", fps)
	}
	if !strings.Contains(fps["bob"]["short"], "…") || strings.HasPrefix(fps["bob"]["short"], "bob") {
		t.Fatalf("short form: %q", fps["bob"]["short"])
	}
	// Someone outside the team asks nothing.
	if code, _ := fingerprintsAs(t, g, "stranger", []string{"bob"}); code != http.StatusForbidden {
		t.Fatalf("stranger: %d", code)
	}
	// Bounded.
	many := make([]string, maxFingerprints+1)
	for i := range many {
		many[i] = "bob"
	}
	if code, _ := fingerprintsAs(t, g, "alice", many); code != http.StatusBadRequest {
		t.Fatalf("too many: %d", code)
	}
}

func TestShortIDNeverShowsTheRawID(t *testing.T) {
	fp := accountfp.New([]byte("k"))
	for _, id := range []string{"0123456789abcdef0123456789abcdef", "aaaaaaaabbbbbbbbccccccccdddddddd"} {
		s := ShortID(fp, aud, app, id)
		if strings.Contains(s, id[:8]) || strings.Contains(s, id[len(id)-8:]) {
			t.Fatalf("ShortID(%s) = %s", id, s)
		}
	}
}
