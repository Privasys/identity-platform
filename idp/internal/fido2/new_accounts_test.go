// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package fido2

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Privasys/idp/internal/store"
)

func TestOnlyTheTwoFormsNameANewAccount(t *testing.T) {
	ok := []string{
		"0123456789abcdef0123456789abcdef",
		strings.Repeat("A", 43), "abcdefghijklmnopqrstuvwxyzABCDEFGHIJ_-01234",
	}
	bad := []string{
		"", "0123456789ABCDEF0123456789ABCDEF", "0123456789abcdef0123456789abcde",
		"0123456789abcdef0123456789abcdef0", strings.Repeat("A", 42), strings.Repeat("A", 44),
		strings.Repeat("A", 42) + "=", strings.Repeat("A", 42) + "+", strings.Repeat("A", 42) + "/",
		"0123456789abcdef​0123456789abcde", // zero-width space
		"‏0123456789abcdef0123456789abcde", // right-to-left mark
		strings.Repeat("A", 41) + "é",      // a letter outside the alphabet
		"0123456789abcdef0123456789abcdef\n",
		strings.Repeat("a", 4096),
		"google:12345",
	}
	for _, id := range ok {
		if !ValidNewAccountID(id) {
			t.Errorf("refused: %q", id)
		}
	}
	for _, id := range bad {
		if ValidNewAccountID(id) {
			t.Errorf("accepted: %q", id)
		}
	}
}

func TestTheNewAccountLimitCountsPerCallerAndHour(t *testing.T) {
	l := newNewAccountLimit(2)
	now := time.Unix(36000, 0)
	l.now = func() time.Time { return now }
	if !l.allow("a") || !l.allow("a") || l.allow("a") {
		t.Fatal("the third account in the hour is allowed")
	}
	if !l.allow("b") {
		t.Fatal("another caller is limited")
	}
	now = now.Add(time.Hour)
	if !l.allow("a") {
		t.Fatal("the next hour is limited")
	}
	if newNewAccountLimit(0).max != DefaultNewAccountsPerHour {
		t.Fatal("no default")
	}
}

func beginAs(t *testing.T, h *Handler, addr string, body map[string]string) int {
	t.Helper()
	b, _ := json.Marshal(body)
	r := httptest.NewRequest("POST", "/fido2/register/begin", strings.NewReader(string(b)))
	r.RemoteAddr = addr + ":1234"
	w := httptest.NewRecorder()
	h.BeginRegistration(w, r)
	return w.Code
}

func TestRegistrationRefusesAChosenMalformedIDAndLimitsNewAccounts(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "idp.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	h, err := NewHandler(Config{RPID: "privasys.id", RPDisplayName: "Privasys", RPOrigins: []string{"https://privasys.id"}, DB: db})
	if err != nil {
		t.Fatal(err)
	}
	h.SetNewAccountLimit(2)

	if code := beginAs(t, h, "198.51.100.1", map[string]string{"userName": "x", "userHandle": "colleague​id"}); code != http.StatusBadRequest {
		t.Fatalf("a malformed new id: %d", code)
	}
	var n int
	_ = db.QueryRow(`SELECT COUNT(*) FROM users`).Scan(&n)
	if n != 0 {
		t.Fatal("a refused id made an account")
	}

	good := strings.Repeat("B", 43)
	if code := beginAs(t, h, "198.51.100.1", map[string]string{"userName": "x", "userHandle": good}); code != http.StatusOK {
		t.Fatalf("a well-formed new id: %d", code)
	}
	if code := beginAs(t, h, "198.51.100.1", map[string]string{"userName": "x"}); code != http.StatusOK {
		t.Fatalf("a server-made id: %d", code)
	}
	if code := beginAs(t, h, "198.51.100.1", map[string]string{"userName": "x", "userHandle": strings.Repeat("C", 43)}); code != http.StatusTooManyRequests {
		t.Fatalf("a third new account in the hour: %d", code)
	}
	if code := beginAs(t, h, "198.51.100.2", map[string]string{"userName": "x", "userHandle": strings.Repeat("C", 43)}); code != http.StatusOK {
		t.Fatalf("another caller: %d", code)
	}

	// An existing account keeps its own id, whatever its form, and its gate:
	// it is not new, so neither the form nor the limit applies.
	if err := db.EnsureUser("legacy:id"); err != nil {
		t.Fatal(err)
	}
	if code := beginAs(t, h, "198.51.100.1", map[string]string{"userName": "x", "userHandle": "legacy:id"}); code != http.StatusForbidden {
		t.Fatalf("an existing account without recovery: %d", code)
	}
}

func TestTheLimitCountsAnIPv6Slash64AsOneCaller(t *testing.T) {
	l := newNewAccountLimit(2)
	if !l.allow("2001:db8:1:2::a") || !l.allow("2001:db8:1:2:ffff::1") {
		t.Fatal("refused too soon")
	}
	if l.allow("2001:db8:1:2:dead:beef:0:1") {
		t.Fatal("another address in the same /64 started a third account")
	}
	if !l.allow("2001:db8:1:3::a") {
		t.Fatal("the next /64 is limited")
	}
	// IPv4, plain or mapped, is one address each.
	if !l.allow("192.0.2.1") || !l.allow("::ffff:192.0.2.1") || l.allow("192.0.2.1") || !l.allow("192.0.2.2") {
		t.Fatal("IPv4 buckets")
	}
	for in, want := range map[string]string{
		"2001:db8:1:2::a": "2001:db8:1:2::/64", "192.0.2.7": "192.0.2.7", "::ffff:192.0.2.7": "192.0.2.7", "not-an-ip": "not-an-ip",
	} {
		if got := addressBucket(in); got != want {
			t.Errorf("addressBucket(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestRegistrationRefusesTheReservedPrefix(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "idp.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	h, err := NewHandler(Config{RPID: "privasys.id", RPDisplayName: "Privasys", RPOrigins: []string{"https://privasys.id"}, DB: db})
	if err != nil {
		t.Fatal(err)
	}
	// A new handle with the prefix, and one that names an existing row (a row
	// made before this check, directly): both refused before anything else.
	if _, err := db.Exec(`INSERT INTO users (user_id) VALUES ('fido2:old')`); err != nil {
		t.Fatal(err)
	}
	for _, handle := range []string{"fido2:new", "FIDO2:new", "fido2:old"} {
		if code := beginAs(t, h, "198.51.100.9", map[string]string{"userName": "x", "userHandle": handle}); code != http.StatusBadRequest {
			t.Errorf("%s: %d", handle, code)
		}
	}
}
