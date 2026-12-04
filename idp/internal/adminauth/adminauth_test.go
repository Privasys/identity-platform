// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package adminauth

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const token = "0123456789abcdef0123456789abcdef"

func TestAllowed(t *testing.T) {
	for _, c := range []struct {
		header, token string
		want          bool
	}{
		{"Bearer " + token, token, true},
		{"Bearer " + token + "x", token, false},
		{"Bearer " + token[1:], token, false},
		{"Bearer ", token, false},
		{"", token, false},
		{token, token, false},
		{"Basic. " + token, token, false},
		{"Bearer ", "", false}, // nobody, when none is configured
		{"", "", false},
	} {
		r := httptest.NewRequest("GET", "/", nil)
		if c.header != "" {
			r.Header.Set("Authorization", c.header)
		}
		if got := Allowed(r, c.token); got != c.want {
			t.Errorf("%q with token %q: %t", c.header, c.token, got)
		}
	}
	if CheckToken("") == nil || CheckToken(token[1:]) == nil || CheckToken(token) != nil {
		t.Error("the shortest token the service starts with is wrong")
	}
}

func TestEveryOperatorsCallIsRecorded(t *testing.T) {
	mux := http.NewServeMux()
	var body string
	guarded := func(h http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			b, _ := io.ReadAll(r.Body)
			body = string(b)
			if !Allowed(r, token) {
				http.Error(w, "no", http.StatusUnauthorized)
				return
			}
			h(w, r)
		}
	}
	ok := guarded(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) })
	for _, p := range []string{
		"POST /admin/roles", "GET /admin/roles", "POST /admin/apps/{app_id}/origins", "POST /admin/notify",
		"POST /clients/{id}/federation/{provider}", "GET /clients/{id}/attributes", "GET /healthz", "GET /administration",
	} {
		mux.HandleFunc(p, ok)
	}
	mux.HandleFunc("POST /clients", guarded(func(w http.ResponseWriter, r *http.Request) {
		Created(r.Context(), "new-id")
		w.WriteHeader(http.StatusCreated)
	}))
	mux.HandleFunc("POST /admin/app-roles", func(_ http.ResponseWriter, r *http.Request) { By(r.Context(), "service account sa-1") })
	mux.HandleFunc("DELETE /admin/roles", guarded(func(http.ResponseWriter, *http.Request) { panic("boom") }))

	path := filepath.Join(t.TempDir(), "record.jsonl")
	call := func(method, url, auth, in string) (entries []Entry, raw string) {
		t.Helper()
		_ = os.Remove(path)
		rec, err := OpenRecord(path)
		if err != nil {
			t.Fatal(err)
		}
		defer rec.f.Close()
		r := httptest.NewRequest(method, url, strings.NewReader(in))
		r.Header.Set("X-Forwarded-For", "1.2.3.4, 203.0.113.7")
		if auth != "" {
			r.Header.Set("Authorization", auth)
		}
		func() {
			defer func() { _ = recover() }()
			rec.Wrap(mux).ServeHTTP(httptest.NewRecorder(), r)
		}()
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, l := range bytes.Split(bytes.TrimSpace(b), []byte("\n")) {
			if len(l) == 0 {
				continue
			}
			var e Entry
			if err := json.Unmarshal(l, &e); err != nil {
				t.Fatal(err)
			}
			entries = append(entries, e)
		}
		return entries, string(b)
	}
	const admin = "Bearer " + token
	for _, c := range []struct {
		method, url, auth, in string
		want                  string // route, status, by, of, set, other, created
	}{
		{"POST", "/admin/roles", admin, `{"user_id":"u1","role":"platform:admin"}`,
			`POST /admin/roles|200|admin token|map[]|map[role:"platform:admin" user_id:"u1"]|[]|`},
		{"POST", "/admin/roles", admin, `{"USER_ID":"u1","Role":"r"} trailing`,
			`POST /admin/roles|200|admin token|map[]|map[role:"r" user_id:"u1"]|[]|`},
		{"POST", "/admin/roles", "Bearer wrong", `{"user_id":"u1"}`,
			`POST /admin/roles|401|refused|map[]|map[]|[]|`},
		{"POST", "/admin/roles", "", ``, `POST /admin/roles|401|refused|map[]|map[]|[]|`},
		{"GET", "/admin/roles?user_id=u2&token=x", admin, ``, `GET /admin/roles|200|admin token|map[]|map[]|[]|`},
		{"POST", "/admin/apps/a1/origins", admin, `{"origins":["https://a.example"]}`,
			`POST /admin/apps/{app_id}/origins|200|admin token|map[app_id:a1]|map[origins:["https://a.example"]]|[]|`},
		{"POST", "/admin/notify", admin, `{"sub":"person","type":"app-message","payload":{"text":"private"},"app_id":"a1"}`,
			`POST /admin/notify|200|admin token|map[]|map[app_id:"a1" type:"app-message"]|[payload sub]|`},
		{"POST", "/clients/c1/federation/microsoft", admin, `{"client_secret":"s3cret","tenant":"t"}`,
			`POST /clients/{id}/federation/{provider}|200|admin token|map[id:c1 provider:microsoft]|map[]|[client_secret tenant]|`},
		{"POST", "/clients", admin, `{"client_name":"Site","client_secret":"s3cret"}`,
			`POST /clients|201|admin token|map[]|map[client_name:"Site"]|[client_secret]|new-id`},
		{"POST", "/admin/app-roles", "Bearer a.b.c", `{"user_id":"u1","role":"r"}`,
			`POST /admin/app-roles|200|service account sa-1|map[]|map[role:"r" user_id:"u1"]|[]|`},
		{"DELETE", "/admin/roles", admin, `{"user_id":"u1"}`, `DELETE /admin/roles|500|admin token|map[]|map[user_id:"u1"]|[]|`},
		{"GET", "/clients/c1/attributes", "", ``, ``}, // public
		{"GET", "/healthz", "", ``, ``},
		{"GET", "/administration", "", ``, ``},
	} {
		body = "not read"
		entries, raw := call(c.method, c.url, c.auth, c.in)
		got := ""
		if len(entries) > 1 {
			t.Errorf("%s %s: %d entries", c.method, c.url, len(entries))
		}
		if len(entries) == 1 {
			e := entries[0]
			set := map[string]string{}
			for k, v := range e.Set {
				set[k] = string(v)
			}
			got = fmt.Sprintf("%s|%d|%s|%v|%v|%v|%s", e.Route, e.Status, e.By, e.Of, set, e.Other, e.Created)
			if e.Address != "203.0.113.7" || e.Time.IsZero() {
				t.Errorf("%s: address %q, time %v", c.url, e.Address, e.Time)
			}
		}
		if got != c.want {
			t.Errorf("%s %s\n got %s\nwant %s", c.method, c.url, got, c.want)
		}
		if body != c.in && c.url != "/admin/app-roles" {
			t.Errorf("%s: the handler read %q", c.url, body)
		}
		for _, secret := range []string{token, "s3cret", "private", "person", "wrong", "a.b.c"} {
			if strings.Contains(raw, secret) {
				t.Errorf("%s: the record holds %q: %s", c.url, secret, raw)
			}
		}
	}

	// Only who proved to be somebody is named, and only their fields are kept:
	// the mux answers some requests itself, and a handler may answer before it
	// checks the caller.
	mux.HandleFunc("POST /admin/early", func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "no", http.StatusBadRequest) })
	mux.HandleFunc("POST /admin/forbidden", guarded(func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "no", http.StatusForbidden) }))
	for _, c := range []struct {
		url, auth, by string
		kept          bool
	}{
		{"//admin/roles", "", "refused", false},
		{"/x/../admin/roles", "Bearer wrong", "refused", false},
		{"//admin/roles", admin, "refused", false}, // no handler saw the token
		{"/admin/early", admin, "refused", false},
		{"/admin/forbidden", admin, "admin token", true},
	} {
		entries, raw := call("POST", c.url, c.auth, `{"user_id":"victim","role":"r"}`)
		if len(entries) != 1 || entries[0].By != c.by || strings.Contains(raw, "victim") != c.kept {
			t.Errorf("%s with %q: %s", c.url, c.auth, raw)
		}
	}

	// A name that the handler takes for another one is recorded as that one.
	if _, raw := call("POST", "/admin/roles", admin, `{"uſer_id":"u1"}`); !strings.Contains(raw, `"set":{"user_id":"u1"}`) {
		t.Errorf("a folded name: %s", raw)
	}
	for _, in := range []string{
		`{"role":"a","role":"b"}`, `{"role":"a","Role":"b"}`, `{"user_id":"a","uſer_id":"b"}`, `{"x":1,"X":2}`,
	} {
		body = "not read"
		entries, raw := call("POST", "/admin/roles", admin, in)
		if len(entries) != 1 || entries[0].Status != http.StatusBadRequest || entries[0].By != "refused" || body != "not read" || entries[0].Set != nil {
			t.Errorf("%s: handler read %q, %s", in, body, raw)
		}
	}
	if entries, _ := call("POST", "/admin/roles", admin, `{"role":{"a":1,"a":2}}`); len(entries) != 1 || entries[0].Status != http.StatusOK {
		t.Errorf("names inside a value are not compared: %+v", entries)
	}

	// The account a read asks for is kept, whatever the body says.
	if e, raw := call("GET", "/admin/roles?user_id=u2", admin, `{"user_id":"u1"}`); len(e) != 1 || e[0].Query != "u2" || string(e[0].Set["user_id"]) != `"u1"` {
		t.Errorf("a read: %s", raw)
	}
	many := "{"
	for i := range maxFields + 1 {
		many += fmt.Sprintf(`"f%d":1,`, i)
	}
	if e, _ := call("POST", "/admin/roles", admin, strings.TrimSuffix(many, ",")+"}"); len(e) != 1 || e[0].Status != http.StatusBadRequest {
		t.Errorf("too many fields: %+v", e)
	}

	// Long values are cut, and a body beyond the limit is refused and recorded.
	if e, raw := call("POST", "/admin/roles", admin, `{"role":"`+strings.Repeat("r", 5000)+`"}`); len(e) != 1 || len(raw) > 2600 {
		t.Errorf("a long value: %d entries, %d bytes", len(e), len(raw))
	}
	if e, _ := call("POST", "/admin/roles", admin, strings.Repeat(" ", maxBody+1)); len(e) != 1 || e[0].Status != http.StatusRequestEntityTooLarge {
		t.Errorf("a body too large: %+v", e)
	}
}

// It is appended to: a restart keeps what is there.
func TestTheRecordIsAppendedTo(t *testing.T) {
	path := filepath.Join(t.TempDir(), "record.jsonl")
	for range 2 {
		rec, err := OpenRecord(path)
		if err != nil {
			t.Fatal(err)
		}
		rec.write(&Entry{Route: "r"})
		_ = rec.f.Close()
	}
	b, _ := os.ReadFile(path)
	if n := bytes.Count(b, []byte("\n")); n != 2 {
		t.Errorf("%d lines", n)
	}
	if _, err := OpenRecord(filepath.Join(t.TempDir(), "missing", "x")); err == nil {
		t.Error("a record that cannot be opened is no error")
	}
}
