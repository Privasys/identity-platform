// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package oidc

import (
	"net/http"
	"net/url"
	"reflect"
	"testing"
	"time"

	"github.com/Privasys/idp/internal/store"
)

// The ID token says when and how the person proved who they are, the same
// after every refresh, and says nothing where the sign-in did not record it.
func TestAuthTimeIsTheSignIns(t *testing.T) {
	reg, db, iss := newDeviceTestEnv(t)
	codes := NewCodeStore()
	token := HandleToken(reg, codes, NewDeviceStore(), NewSessionStore(), iss, db, nil, nil)
	if _, err := db.Exec("INSERT INTO users (user_id) VALUES ('acct-1')"); err != nil {
		t.Fatal(err)
	}
	refresh := func(rt string) map[string]any {
		t.Helper()
		code, body := postForm(t, token, "/token", url.Values{
			"grant_type": {"refresh_token"}, "client_id": {"privasys-cli"}, "refresh_token": {rt}})
		if code != http.StatusOK {
			t.Fatalf("refresh: %d %v", code, body)
		}
		return body
	}
	check := func(what string, body map[string]any, at time.Time, amr any) {
		t.Helper()
		id, err := Claims(body["id_token"].(string))
		if err != nil {
			t.Fatal(err)
		}
		var want any
		if !at.IsZero() {
			want = float64(at.Unix())
		}
		if id["auth_time"] != want || !reflect.DeepEqual(id["amr"], amr) {
			t.Errorf("%s: auth_time %v amr %v, want %v %v", what, id["auth_time"], id["amr"], want, amr)
		}
		access, _ := Claims(body["access_token"].(string))
		if access["auth_time"] != nil || access["amr"] != nil {
			t.Errorf("%s: the access token says auth_time %v amr %v", what, access["auth_time"], access["amr"])
		}
	}

	earlier := time.Now().Add(-3 * time.Hour)
	for _, c := range []struct {
		name string
		at   time.Time
		amr  []string
		want any
	}{
		{"passkey", earlier, []string{"webauthn"}, []any{"webauthn"}},
		{"no evidence", time.Time{}, nil, nil},
	} {
		code, body := postForm(t, token, "/token", url.Values{
			"grant_type": {"authorization_code"}, "client_id": {"privasys-cli"}, "code_verifier": {testPKCEVerifier},
			"code": {codes.Create(&AuthCode{ClientID: "privasys-cli", UserID: "acct-1", Scope: "openid offline_access",
				CodeChallenge: testPKCEChallenge, CodeChallengeMethod: "S256", AuthTime: c.at, AMR: c.amr})}})
		if code != http.StatusOK {
			t.Fatalf("%s: %d %v", c.name, code, body)
		}
		check(c.name, body, c.at, c.want)
		for range 2 {
			body = refresh(body["refresh_token"].(string))
			check(c.name+", refreshed", body, c.at, c.want)
		}
	}

	// A refresh token from before the time was recorded.
	old, err := issueRefreshToken(db, store.RefreshToken{UserID: "acct-1", ClientID: "privasys-cli", Scope: "openid offline_access"})
	if err != nil {
		t.Fatal(err)
	}
	check("older refresh token", refresh(old), time.Time{}, nil)
}
