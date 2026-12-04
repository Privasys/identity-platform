// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package admin

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Privasys/idp/internal/clients"
	"github.com/Privasys/idp/internal/sessions"
	"github.com/Privasys/idp/internal/store"
)

func TestEndSignIns(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "idp.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	s, err := sessions.New(db)
	if err != nil {
		t.Fatal(err)
	}
	reg := clients.NewRegistry(db)
	for _, id := range []string{"site", "other", "cli"} {
		if _, err := reg.RegisterWithID(id, id, []string{"https://" + id + ".example/"}, "", []string{"email"}); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.EnsureUser("acct"); err != nil {
		t.Fatal(err)
	}
	cut := time.Now().UTC().Add(-time.Hour)
	old, recent := cut.Add(-time.Minute), cut.Add(time.Minute)
	must := func(_ any, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	add := func(client string, created time.Time) string {
		t.Helper()
		ss, err := s.Create("", "acct", client, "", 24*time.Hour)
		must(nil, err)
		must(db.Exec(`UPDATE sessions SET created_at = ?, encauth_blob = 'x' WHERE sid = ?`, created, ss.SID))
		must(db.Exec(`INSERT INTO session_encauth (sid, app_id, host, blob) VALUES (?, 'app', 'app.example', 'x')`, ss.SID))
		must(nil, s.RecordFrameKey(ss.SID, "jkt"))
		return ss.SID
	}
	token := func(hash, client, sid string, created time.Time) {
		t.Helper()
		must(nil, db.StoreRefreshToken(hash, store.RefreshToken{UserID: "acct", ClientID: client, SID: sid}, time.Now().Add(24*time.Hour)))
		must(db.Exec(`UPDATE refresh_tokens SET created_at = ? WHERE token_hash = ?`, created, hash))
	}
	oldSite, oldOther, newSite, oldCLI := add("site", old), add("other", old), add("site", recent), add("cli", old)
	key, appKey, spend := add(sessions.APIKeyClientID, old), add(sessions.AppKeyClientID, old), add("spend:app", old)
	ended := add("site", old)
	must(nil, s.Revoke(ended))
	token("old-1", "site", oldSite, old)
	token("old-2", "site", oldSite, recent) // rotated since
	token("other", "other", oldOther, old)
	token("new", "site", newSite, recent)
	token("cli", "cli", oldCLI, old)
	token("cli-gone", "cli", "gone", old)
	token("ended", "site", ended, old)
	token("gone", "other", "gone", recent)
	token("bare-old", "site", "", old)
	token("bare-new", "site", "", recent)

	h := HandleEndSignIns(s, "admin")
	run := func(auth, body string) (int, sessions.EndAllReport) {
		t.Helper()
		r := httptest.NewRequest("POST", "/admin/sessions/end", strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+auth)
		rec := httptest.NewRecorder()
		h(rec, r)
		var rep sessions.EndAllReport
		if rec.Code == http.StatusOK {
			must(nil, json.Unmarshal(rec.Body.Bytes(), &rep))
		}
		return rec.Code, rep
	}
	state := func() (live []string, tokens map[string]bool, approvals, frameKeys int) {
		t.Helper()
		for _, sid := range []string{oldSite, oldOther, newSite, oldCLI, key, appKey, spend} {
			if s.IsActive(sid) {
				live = append(live, sid)
			}
		}
		tokens = map[string]bool{}
		rows, err := db.Query(`SELECT token_hash FROM refresh_tokens`)
		must(nil, err)
		defer rows.Close()
		for rows.Next() {
			var h string
			must(nil, rows.Scan(&h))
			tokens[h] = true
		}
		must(nil, db.QueryRow(`SELECT COUNT(*) FROM session_encauth WHERE sid IN (?, ?)`, oldSite, oldOther).Scan(&approvals))
		must(nil, db.QueryRow(`SELECT COUNT(*) FROM session_frame_keys WHERE sid IN (?, ?)`, oldSite, oldOther).Scan(&frameKeys))
		return
	}
	when := `"before":"` + cut.Format(time.RFC3339Nano) + `"`

	for name, c := range map[string]struct {
		auth, body string
		want       int
	}{
		"no admin":          {"x", `{` + when + `,"apply":true}`, http.StatusUnauthorized},
		"no moment":         {"admin", `{"apply":true}`, http.StatusBadRequest},
		"the future":        {"admin", `{"before":"2999-01-01T00:00:00Z","apply":true}`, http.StatusBadRequest},
		"an unknown client": {"admin", `{` + when + `,"keep":["cli","clii"],"apply":true}`, http.StatusBadRequest},
		"a misspelt field":  {"admin", `{` + when + `,"keeps":["cli"],"apply":true}`, http.StatusBadRequest},
	} {
		if code, _ := run(c.auth, c.body); code != c.want {
			t.Errorf("%s: %d, want %d", name, code, c.want)
		}
	}
	if code := func() int {
		rec := httptest.NewRecorder()
		HandleEndSignIns(s, "")(rec, httptest.NewRequest("POST", "/", strings.NewReader(`{`+when+`,"apply":true}`)))
		return rec.Code
	}(); code != http.StatusUnauthorized {
		t.Errorf("without a configured admin token: %d", code)
	}

	beforeLive, beforeTokens, _, _ := state()
	code, dry := run("admin", `{`+when+`,"keep":["cli"]}`)
	if live, tokens, approvals, keys := state(); code != http.StatusOK || dry.Applied ||
		!reflect.DeepEqual(live, beforeLive) || !reflect.DeepEqual(tokens, beforeTokens) || approvals != 2 || keys != 2 {
		t.Fatalf("counting changed something: %d %+v", code, dry)
	}

	code, rep := run("admin", `{`+when+`,"keep":["cli"],"apply":true}`)
	if code != http.StatusOK || !rep.Applied {
		t.Fatal(code, rep)
	}
	if want := map[string]int{"site": 1, "other": 1}; !reflect.DeepEqual(rep.Ended, want) {
		t.Errorf("ended %v, want %v", rep.Ended, want)
	}
	if want := map[string]int{"site": 4, "other": 2}; !reflect.DeepEqual(rep.RefreshTokens, want) {
		t.Errorf("refresh tokens %v, want %v", rep.RefreshTokens, want)
	}
	if want := map[string]int{"cli": 1, "api-key": 1, "app-key": 1, "spend": 1}; !reflect.DeepEqual(rep.Remaining, want) {
		t.Errorf("remaining %v, want %v", rep.Remaining, want)
	}
	if rep.Approvals != 2 {
		t.Errorf("approvals %d", rep.Approvals)
	}
	dry.Applied = true
	if !reflect.DeepEqual(dry, rep) {
		t.Errorf("the count said %+v, the run did %+v", dry, rep)
	}
	live, tokens, approvals, keys := state()
	if want := []string{newSite, oldCLI, key, appKey, spend}; !reflect.DeepEqual(live, want) {
		t.Errorf("live %v, want %v", live, want)
	}
	if want := map[string]bool{"new": true, "cli": true, "cli-gone": true, "bare-new": true}; !reflect.DeepEqual(tokens, want) {
		t.Errorf("tokens %v, want %v", tokens, want)
	}
	if approvals != 0 || keys != 0 {
		t.Errorf("left: %d approvals, %d frame keys", approvals, keys)
	}
	list, err := s.ListRevokedSince(cut.Unix())
	must(nil, err)
	if got := strings.Join(list, " "); !strings.Contains(got, oldSite) || !strings.Contains(got, oldOther) || strings.Contains(got, newSite) {
		t.Errorf("the list of ended sessions: %v", list)
	}
	if _, again := run("admin", `{`+when+`,"keep":["cli"],"apply":true}`); len(again.Ended) != 0 || len(again.RefreshTokens) != 0 {
		t.Errorf("a second run ended more: %+v", again)
	}
}
