// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

package recovery

import (
	"context"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Privasys/idp/internal/push"
	"github.com/Privasys/idp/internal/signinpush"
)

const testDismissKey = "AbCdEfGhIjKlMnOpQrStUv"

// captureDismiss records what would have been pushed.
func captureDismiss(t *testing.T) func(n int) []push.Message {
	t.Helper()
	var mu sync.Mutex
	var sent []push.Message
	got := make(chan struct{}, 16)
	sendDismiss = func(_ context.Context, _ push.Store, _ string, m push.Message) error {
		mu.Lock()
		sent = append(sent, m)
		mu.Unlock()
		got <- struct{}{}
		return nil
	}
	t.Cleanup(func() { sendDismiss = push.Notify })
	return func(n int) []push.Message {
		for i := 0; i < n; i++ {
			select {
			case <-got:
			case <-time.After(2 * time.Second):
				t.Fatalf("only %d of %d pushes sent", i, n)
			}
		}
		// Anything more would be a push too many.
		select {
		case <-got:
			t.Fatalf("more than %d pushes sent", n)
		case <-time.After(50 * time.Millisecond):
		}
		mu.Lock()
		defer mu.Unlock()
		return append([]push.Message(nil), sent...)
	}
}

// The binding key of each test phone, by its push token.
var dismissKeys = map[string]bindKey{}

// dismissBody is a dismissal signed by the phone's binding key, when it has one.
func dismissBody(token string) string {
	at := time.Now().Unix()
	sig := ""
	if k, ok := dismissKeys[token]; ok {
		sig = k.sign(pushDismissText(token, testDismissKey, at))
	}
	return `{"push_token":"` + token + `","key":"` + testDismissKey + `","issued_at":` + strconv.FormatInt(at, 10) + `,"sig":"` + sig + `"}`
}

// A push token is not a secret: without the phone's signature a dismissal
// reaches nobody, and neither does one signed for another key or long ago.
func TestDismissNeedsThePhonesSignature(t *testing.T) {
	mux, register := dismissMux(t)
	register("alice-drive", tagA, "tokA")
	register("alice-drive", tagB, "tokB")
	wait := captureDismiss(t)
	k := dismissKeys["tokA"]
	now, old := time.Now().Unix(), time.Now().Add(-time.Hour).Unix()
	for _, body := range []string{
		`{"push_token":"tokA","key":"` + testDismissKey + `"}`,
		`{"push_token":"tokA","key":"` + testDismissKey + `","issued_at":` + strconv.FormatInt(now, 10) + `,"sig":"` + dismissKeys["tokB"].sign(pushDismissText("tokA", testDismissKey, now)) + `"}`,
		`{"push_token":"tokA","key":"` + testDismissKey + `","issued_at":` + strconv.FormatInt(now, 10) + `,"sig":"` + k.sign(pushDismissText("tokA", "AnotherKeyOfTheSameLen", now)) + `"}`,
		`{"push_token":"tokA","key":"` + testDismissKey + `","issued_at":` + strconv.FormatInt(old, 10) + `,"sig":"` + k.sign(pushDismissText("tokA", testDismissKey, old)) + `"}`,
	} {
		if rec := call(mux, "POST", "/push/dismiss", body, ""); rec.Code != http.StatusOK {
			t.Fatalf("%s: %d", body, rec.Code)
		}
	}
	wait(0)
}

func dismissMux(t *testing.T) (*http.ServeMux, func(user, tag, token string)) {
	t.Helper()
	h, db, mux := identityTestHandler(t)
	mux.HandleFunc("POST /push/dismiss", h.HandleDismissNotification)
	return mux, func(user, tag, token string) {
		if err := db.UpsertDevicePushTarget(user, tag, token, "", ""); err != nil {
			t.Fatal(err)
		}
		// A token named "claimed…" stays as a registration nobody proved.
		if strings.HasPrefix(token, "claimed") {
			return
		}
		k, ok := dismissKeys[token]
		if !ok {
			k = newBindKey(t)
			dismissKeys[token] = k
		}
		if err := db.BindPushToken(token, k.pub); err != nil {
			t.Fatal(err)
		}
		if err := db.SetPushBinding(user, token, k.pub, true); err != nil {
			t.Fatal(err)
		}
	}
}

// A token someone attached to the holder's identity without proving it is
// theirs is nobody's other phone: it is sent nothing, and can clear nothing.
func TestDismissIgnoresUnboundRegistrations(t *testing.T) {
	mux, register := dismissMux(t)
	register("alice-drive", tagA, "tokA")
	register("alice-drive", tagB, "claimedB")
	wait := captureDismiss(t)

	call(mux, "POST", "/push/dismiss", dismissBody("tokA"), "")
	call(mux, "POST", "/push/dismiss", dismissBody("claimedB"), "")
	wait(0)
}

func TestDismissReachesTheHoldersOtherPhonesOnly(t *testing.T) {
	mux, register := dismissMux(t)
	register("alice-drive", tagA, "tokA")
	register("alice-drive", tagB, "tokB")
	register("bob", tagB, "tokBob")
	wait := captureDismiss(t)

	rec := call(mux, "POST", "/push/dismiss", dismissBody("tokA"), "")
	if rec.Code != http.StatusOK {
		t.Fatalf("dismiss: %d %s", rec.Code, rec.Body)
	}
	sent := wait(1)
	m := sent[0]
	if m.Token != "tokB" || !m.Background || m.Data["type"] != "notification-dismiss" || m.Data["key"] != testDismissKey {
		t.Fatalf("sent %+v, want one silent dismiss to tokB", m)
	}
}

func TestDismissReachesEachPhoneOnceAcrossIdentities(t *testing.T) {
	mux, register := dismissMux(t)
	// One phone pair registered under two of the holder's identities.
	register("alice-drive", tagA, "tokA")
	register("alice-drive", tagB, "tokB")
	register("alice-ai", tagA, "tokA")
	register("alice-ai", tagB, "tokB")
	wait := captureDismiss(t)

	call(mux, "POST", "/push/dismiss", dismissBody("tokA"), "")
	var tokens []string
	for _, m := range wait(1) {
		tokens = append(tokens, m.Token)
	}
	sort.Strings(tokens)
	if len(tokens) != 1 || tokens[0] != "tokB" {
		t.Fatalf("tokens %v", tokens)
	}
}

func TestDismissFromAnUnknownTokenSendsNothingAndSaysTheSame(t *testing.T) {
	mux, register := dismissMux(t)
	register("alice-drive", tagA, "tokA")
	wait := captureDismiss(t)

	rec := call(mux, "POST", "/push/dismiss", dismissBody("nobody"), "")
	if rec.Code != http.StatusOK || rec.Body.String() != `{"status":"ok"}`+"\n" && rec.Body.String() != `{"status":"ok"}` {
		t.Fatalf("unknown token: %d %q", rec.Code, rec.Body)
	}
	wait(0)
}

func TestDismissRefusesABadRequest(t *testing.T) {
	mux, _ := dismissMux(t)
	for _, body := range []string{
		`{"push_token":"tokA","key":"short"}`,
		`{"push_token":"tokA","key":"has spaces in it, sixteen+"}`,
		`{"key":"` + testDismissKey + `"}`,
	} {
		if rec := call(mux, "POST", "/push/dismiss", body, ""); rec.Code != http.StatusBadRequest {
			t.Fatalf("%s: %d", body, rec.Code)
		}
	}
}

// A sign-in's notification: each phone it went to is sent its own push ids,
// never the key every phone shares; a phone it did not go to gets the key.
func TestDismissSendsEachPhoneItsOwnSignInPushIDs(t *testing.T) {
	mux, register := dismissMux(t)
	register("alice-drive", tagA, "tokA")
	register("alice-drive", tagB, "tokB")
	register("alice-drive", "phoneCphoneCphoneCphon", "tokC")
	ref := "dismiss-test-ref-" + strconv.FormatInt(time.Now().UnixNano(), 10)
	signinpush.Remember(ref, time.Now().Add(5*time.Minute), map[string]string{"tokA": "idA", "tokB": "idB1"})
	signinpush.Remember(ref, time.Now().Add(5*time.Minute), map[string]string{"tokB": "idB2"})
	key := signinpush.DismissKey(ref)
	wait := captureDismiss(t)

	at := time.Now().Unix()
	body := `{"push_token":"tokA","key":"` + key + `","issued_at":` + strconv.FormatInt(at, 10) +
		`,"sig":"` + dismissKeys["tokA"].sign(pushDismissText("tokA", key, at)) + `"}`
	if rec := call(mux, "POST", "/push/dismiss", body, ""); rec.Code != http.StatusOK {
		t.Fatalf("dismiss: %d %s", rec.Code, rec.Body)
	}
	got := map[string]map[string]string{}
	for _, m := range wait(2) {
		got[m.Token] = m.Data
	}
	if d := got["tokB"]; len(d) != 2 || d["type"] != "notification-dismiss" || d["push_id"] != "idB1.idB2" {
		t.Fatalf("tokB sent %v, want its own push ids only", d)
	}
	if d := got["tokC"]; len(d) != 2 || d["type"] != "notification-dismiss" || d["key"] != key {
		t.Fatalf("tokC sent %v, want the key", d)
	}
	if _, ok := got["tokA"]; ok {
		t.Fatal("the answering phone was sent a dismiss")
	}
}
