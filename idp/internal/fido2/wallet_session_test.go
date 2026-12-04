// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package fido2

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Privasys/idp/internal/walletsession"
)

func TestWalletSessionsEnd(t *testing.T) {
	s := newWalletSessionStore()
	h := &Handler{walletSessions: s}
	own, signIn := s.issue("acct", "cred", false, ""), s.issue("acct", "cred", true, "site")
	for _, tok := range []string{own, signIn} {
		if !strings.HasPrefix(tok, walletsession.Prefix) {
			t.Fatalf("token %q has no prefix", tok)
		}
		if user, ok := s.Resolve(tok); !ok || user != "acct" {
			t.Fatalf("%q does not resolve", tok)
		}
	}
	if s.isSignIn(own) || !s.isSignIn(signIn) || s.isSignIn("unknown") {
		t.Fatal("the marks are wrong")
	}
	if _, ok := h.OwnWalletSessionResolver()(signIn); ok {
		t.Fatal("a sign-in's session is taken as the wallet's own")
	}
	if _, ok := h.OwnWalletSessionResolver()(own); !ok {
		t.Fatal("the wallet's own session is refused")
	}
	if ttl := time.Until(s.sessions[signIn].expiresAt); ttl > signInSessionMax {
		t.Fatalf("a sign-in's session lives %v", ttl)
	}

	// Use does not carry a session past its end.
	for tok, end := range map[string]time.Duration{own: walletSessionMax, signIn: signInSessionMax} {
		e := s.sessions[tok]
		e.issuedAt = time.Now().Add(-end + time.Minute)
		e.expiresAt = time.Now().Add(time.Second)
		s.sessions[tok] = e
		if _, ok := s.Resolve(tok); !ok {
			t.Fatal("refused before its end")
		}
		if ttl := time.Until(s.sessions[tok].expiresAt); ttl > time.Minute {
			t.Fatalf("lives %v past its end", ttl)
		}
		e.expiresAt = time.Now().Add(-time.Second)
		s.sessions[tok] = e
		if _, ok := s.Resolve(tok); ok {
			t.Fatal("accepted after its end")
		}
	}
}

func TestGuardSignInSessions(t *testing.T) {
	s := newWalletSessionStore()
	h := &Handler{walletSessions: s}
	srv := h.GuardSignInSessions(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	for query, want := range map[string]int{
		"":                                    http.StatusNoContent,
		"?session_id=":                        http.StatusNoContent,
		"?session_id=s":                       http.StatusUnauthorized,
		"?session_id=&binding_challenge=AAAA": http.StatusUnauthorized,
	} {
		signIn := isSignInCeremony(httptest.NewRequest("POST", "/fido2/authenticate/begin"+query, nil))
		r := httptest.NewRequest("POST", "/api-keys", nil)
		r.Header.Set("Authorization", "Bearer wallet:"+s.issue("acct", "cred", signIn, ""))
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, r)
		if rec.Code != want {
			t.Errorf("a ceremony begun with %q: %d, want %d", query, rec.Code, want)
		}
	}
}

func TestASignInSessionKnowsItsClient(t *testing.T) {
	h := &Handler{walletSessions: newWalletSessionStore()}
	if got := h.clientOf("pending"); got != "" {
		t.Errorf("without a lookup: %q", got)
	}
	h.SetSignInClientResolver(func(id string) string { return map[string]string{"pending": "site", "": "wrong"}[id] })
	for id, want := range map[string]string{"pending": "site", "an app's own relay session": "", "": ""} {
		if got := h.clientOf(id); got != want {
			t.Errorf("%q: %q, want %q", id, got, want)
		}
	}
	if c, ok := h.walletSessions.signInClient(h.walletSessions.issue("acct", "cred", true, "site")); !ok || c != "site" {
		t.Errorf("the session of a sign-in: %q, %t", c, ok)
	}
}
