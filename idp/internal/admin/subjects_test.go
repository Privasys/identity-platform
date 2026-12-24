// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package admin

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Privasys/idp/internal/tokens"
)

// The one subject endpoint left is the forward derivation an operator needs
// for a re-key. Nothing resolves a subject back to an account.
func TestSubjectsForIsForwardOnly(t *testing.T) {
	dir := t.TempDir()
	iss, _ := tokens.NewIssuer(filepath.Join(dir, "k.pem"), "https://privasys.id")

	post := func(h http.HandlerFunc, body, token string) (int, map[string]map[string]string) {
		req := httptest.NewRequest("POST", "/", strings.NewReader(body))
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		rec := httptest.NewRecorder()
		h(rec, req)
		var out map[string]map[string]string
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}
	forH := HandleSubjectsFor(iss, func(string) (string, error) { return "drive", nil }, "admin")

	if code, _ := post(forH, `{"client_id":"drive","accounts":["acct-1"]}`, ""); code != http.StatusUnauthorized {
		t.Fatalf("no admin token: %d", code)
	}
	code, out := post(forH, `{"client_id":"drive","accounts":["acct-1","acct-2"]}`, "admin")
	if code != http.StatusOK || out["subjects"]["acct-1"] != iss.SubjectFor("acct-1", "drive") {
		t.Fatalf("subjects for: %d %v", code, out)
	}
	if out["subjects"]["acct-1"] == out["subjects"]["acct-2"] || out["subjects"]["acct-1"] == "acct-1" {
		t.Fatal("subjects are not distinct per account, or equal the account")
	}
}

// The mapping is refused while the client cannot be given its own subjects
// (no subject root), and never hands out the account id as a subject.
func TestSubjectsForRefusesWithoutSubjects(t *testing.T) {
	dir := t.TempDir()
	iss, _ := tokens.NewIssuer(filepath.Join(dir, "k.pem"), "https://privasys.id")
	call := func(sectorOf func(string) (string, error)) int {
		req := httptest.NewRequest("POST", "/", strings.NewReader(`{"client_id":"drive","accounts":["acct-1"]}`))
		req.Header.Set("Authorization", "Bearer admin")
		rec := httptest.NewRecorder()
		HandleSubjectsFor(iss, sectorOf, "admin")(rec, req)
		return rec.Code
	}
	if code := call(func(string) (string, error) { return "", errors.New("no subject root") }); code != http.StatusConflict {
		t.Fatalf("no subject root: %d", code)
	}
	if code := call(func(string) (string, error) { return "", nil }); code != http.StatusConflict {
		t.Fatalf("shared sector (the account id): %d", code)
	}
	if code := call(func(string) (string, error) { return tokens.SectorOnSubjectRoot("drive"), nil }); code != http.StatusConflict {
		t.Fatalf("v2 with no subject root loaded: %d", code)
	}
}
