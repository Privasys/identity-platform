// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

package recovery

import (
	"bytes"
	"encoding/json"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"sort"
	"strings"
	"testing"
	"time"
)

const pruneToken = "ExponentPushToken[prune-phone]"

// pruneRig: a phone whose token is bound to k, holding alice; alice-2 and bob
// are still registered on its token; alice is also on another phone.
func pruneRig(t *testing.T) (*bindRig, bindKey) {
	t.Helper()
	r := newBindRig(t)
	k := newBindKey(t)
	for _, u := range []string{"alice", "alice-2", "bob"} {
		if err := r.db.UpsertDevicePushTarget(u, "prune-phone-tag-0001", pruneToken, "", ""); err != nil {
			t.Fatal(err)
		}
	}
	if err := r.db.UpsertDevicePushTarget("alice", "other-phone-tag-0002", "ExponentPushToken[other-phone]", "", ""); err != nil {
		t.Fatal(err)
	}
	if err := r.db.BindPushToken(pruneToken, k.pub); err != nil {
		t.Fatal(err)
	}
	return r, k
}

func (r *bindRig) post(h http.HandlerFunc, path string, body map[string]any) *httptest.ResponseRecorder {
	r.t.Helper()
	raw, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(raw))
	w := httptest.NewRecorder()
	h(w, req)
	return w
}

func (r *bindRig) list(k bindKey, token string, at int64, sig string) *httptest.ResponseRecorder {
	if sig == "" {
		sig = k.sign(pushPruneListText(token, at))
	}
	return r.post(r.h.HandleListPushRegistrations, "/push-token/registrations", map[string]any{
		"push_token": token, "bind_pub": k.pub, "issued_at": at, "sig": sig,
	})
}

func (r *bindRig) drop(k bindKey, token string, at int64, handles []string, sig string) *httptest.ResponseRecorder {
	if sig == "" {
		sig = k.sign(pushPruneDropText(token, at, handles))
	}
	return r.post(r.h.HandleDropPushRegistrations, "/push-token/drop", map[string]any{
		"push_token": token, "handles": handles, "bind_pub": k.pub, "issued_at": at, "sig": sig,
	})
}

func (r *bindRig) usersOn(token string) []string {
	r.t.Helper()
	ids, err := r.db.PushTokenUserIDs(token)
	if err != nil {
		r.t.Fatal(err)
	}
	sort.Strings(ids)
	return ids
}

func sortedHandles(token string, users ...string) []string {
	var out []string
	for _, u := range users {
		out = append(out, PushRegistrationHandle(token, u))
	}
	sort.Strings(out)
	return out
}

func TestPushPruneWholeExchange(t *testing.T) {
	r, k := pruneRig(t)
	at := r.now.Unix()

	w := r.list(k, pruneToken, at, "")
	if w.Code != http.StatusOK {
		t.Fatalf("list: %d %s", w.Code, w.Body)
	}
	var got struct {
		Handles []string `json:"handles"`
	}
	json.Unmarshal(w.Body.Bytes(), &got)
	want := sortedHandles(pruneToken, "alice", "alice-2", "bob")
	if strings.Join(got.Handles, ",") != strings.Join(want, ",") {
		t.Fatalf("handles: %v, want %v", got.Handles, want)
	}
	for _, id := range []string{"alice", "alice-2", "bob"} {
		if strings.Contains(w.Body.String(), `"`+id+`"`) {
			t.Fatalf("the listing names an identity: %s", w.Body)
		}
	}

	w = r.drop(k, pruneToken, at, sortedHandles(pruneToken, "alice-2", "bob"), "")
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"dropped":2`) {
		t.Fatalf("drop: %d %s", w.Code, w.Body)
	}
	if u := r.usersOn(pruneToken); strings.Join(u, ",") != "alice" {
		t.Fatalf("left on the token: %v", u)
	}
	if u := r.usersOn("ExponentPushToken[other-phone]"); strings.Join(u, ",") != "alice" {
		t.Fatalf("another phone's rows changed: %v", u)
	}
}

func TestPushPruneProofIsTheTokensKey(t *testing.T) {
	r, k := pruneRig(t)
	other := newBindKey(t)
	at := r.now.Unix()
	hs := sortedHandles(pruneToken, "bob")

	cases := map[string]*httptest.ResponseRecorder{
		"another key, its own valid signature": r.list(other, pruneToken, at, ""),
		"a drop signed by another key":         r.drop(other, pruneToken, at, hs, ""),
		"a token with no proven key":           r.list(k, "ExponentPushToken[other-phone]", at, ""),
		"the drop label on a listing":          r.list(k, pruneToken, at, k.sign(pushPruneDropText(pruneToken, at, nil))),
		"the listing label on a drop":          r.drop(k, pruneToken, at, hs, k.sign(pushPruneListText(pruneToken, at))),
		"signed for another token":             r.drop(k, pruneToken, at, hs, k.sign(pushPruneDropText("ExponentPushToken[x]", at, hs))),
		"too old":                              r.list(k, pruneToken, at-int64(pushRegisterWindow/time.Second), ""),
		"from the future":                      r.drop(k, pruneToken, at+int64(pushRegisterWindow/time.Second), hs, ""),
		"signed over fewer handles": r.drop(k, pruneToken, at, sortedHandles(pruneToken, "alice-2", "bob"),
			k.sign(pushPruneDropText(pruneToken, at, sortedHandles(pruneToken, "bob")))),
		"a malformed signature": r.list(k, pruneToken, at, "AAAA"),
	}
	for name, w := range cases {
		if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "not allowed") {
			t.Errorf("%s: %d %s, want 403 not allowed", name, w.Code, w.Body)
		}
	}
	if u := r.usersOn(pruneToken); len(u) != 3 {
		t.Fatalf("a refused request deleted rows: %v", u)
	}
}

func TestPushPruneDropListIsStrict(t *testing.T) {
	r, k := pruneRig(t)
	at := r.now.Unix()
	hs := sortedHandles(pruneToken, "alice-2", "bob")
	foreign := PushRegistrationHandle("ExponentPushToken[other-phone]", "alice")

	cases := map[string][]string{
		"empty":                 {},
		"upper case":            {strings.ToUpper(hs[0])},
		"too short":             {hs[0][:63]},
		"not sorted":            {hs[1], hs[0]},
		"repeated":              {hs[0], hs[0]},
		"on another token":      {foreign},
		"one known, one absent": sortedStrings(hs[0], strings.Repeat("0", 64)),
	}
	for name, list := range cases {
		w := r.drop(k, pruneToken, at, list, "")
		if w.Code != http.StatusBadRequest {
			t.Errorf("%s: %d %s, want 400", name, w.Code, w.Body)
		}
	}
	// More handles than rows on the token.
	many := sortedStrings(strings.Repeat("1", 64), strings.Repeat("2", 64), strings.Repeat("3", 64), strings.Repeat("4", 64))
	if w := r.drop(k, pruneToken, at, many, ""); w.Code != http.StatusBadRequest {
		t.Errorf("more handles than rows: %d %s", w.Code, w.Body)
	}
	if u := r.usersOn(pruneToken); len(u) != 3 {
		t.Fatalf("a refused list deleted rows: %v", u)
	}
}

func sortedStrings(s ...string) []string {
	sort.Strings(s)
	return s
}

func TestPushPruneLogsNoIdsHandlesOrToken(t *testing.T) {
	r, k := pruneRig(t)
	var buf bytes.Buffer
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })

	at := r.now.Unix()
	r.list(k, pruneToken, at, "")
	r.drop(k, pruneToken, at, sortedHandles(pruneToken, "bob"), "")
	r.drop(k, pruneToken, at, []string{strings.Repeat("0", 64)}, "")
	r.list(newBindKey(t), pruneToken, at, "")

	out := buf.String()
	if !strings.Contains(out, "dropped 1 registration(s)") || !strings.Contains(out, pushTokenLogName(pruneToken)) {
		t.Fatalf("the drop is not in the log: %q", out)
	}
	for _, secret := range append([]string{"alice", "bob", pruneToken, "prune-phone"}, sortedHandles(pruneToken, "alice", "alice-2", "bob")...) {
		if strings.Contains(out, secret) {
			t.Fatalf("the log carries %q: %q", secret, out)
		}
	}
}

func TestPushPruneIsRateLimitedPerTokenAfterTheProof(t *testing.T) {
	r, k := pruneRig(t)
	at := r.now.Unix()
	// Refused proofs do not use up the phone's allowance.
	for i := 0; i < pushPruneDailyLimit+5; i++ {
		r.list(newBindKey(t), pruneToken, at, "")
	}
	for i := 0; i < pushPruneDailyLimit; i++ {
		if w := r.list(k, pruneToken, at, ""); w.Code != http.StatusOK {
			t.Fatalf("listing %d: %d %s", i, w.Code, w.Body)
		}
	}
	if w := r.drop(k, pruneToken, at, sortedHandles(pruneToken, "bob"), ""); w.Code != http.StatusTooManyRequests {
		t.Fatalf("over the limit: %d %s", w.Code, w.Body)
	}
	if u := r.usersOn(pruneToken); len(u) != 3 {
		t.Fatalf("a limited drop deleted rows: %v", u)
	}
}

func TestPushPruneRoutes(t *testing.T) {
	r, k := pruneRig(t)
	mux := http.NewServeMux()
	mux.HandleFunc("POST /push-token", r.h.HandleRegisterPushToken)
	mux.HandleFunc("POST /push-token/bind", r.h.HandleBindPushToken)
	r.h.RegisterPushPruneRoutes(mux)

	at := r.now.Unix()
	raw, _ := json.Marshal(map[string]any{"push_token": pruneToken, "bind_pub": k.pub, "issued_at": at, "sig": k.sign(pushPruneListText(pruneToken, at))})
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/push-token/registrations", bytes.NewReader(raw)))
	if w.Code != http.StatusOK {
		t.Fatalf("/push-token/registrations: %d %s", w.Code, w.Body)
	}
	w = httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/push-token/drop", strings.NewReader(`{}`)))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("/push-token/drop: %d %s", w.Code, w.Body)
	}
}

// The wallet checks the same vector (wallet/src/__tests__/push-prune.test.ts).
func TestPushRegistrationHandleVector(t *testing.T) {
	const want = "ce47a5594d20c97669513121ebbeb09bf4505f17240cc23e8c8d12f6f2fb10c0"
	if got := PushRegistrationHandle("ExponentPushToken[vector]", "user-0001-abcdefgh"); got != want {
		t.Fatalf("handle %s, want %s", got, want)
	}
}
