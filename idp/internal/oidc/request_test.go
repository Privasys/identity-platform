// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package oidc

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Privasys/idp/internal/clients"
)

type requestEnv struct {
	t        *testing.T
	reg      *clients.Registry
	sessions *SessionStore
	mux      *http.ServeMux
}

func newRequestEnv(t *testing.T) *requestEnv {
	reg, _, _ := newDeviceTestEnv(t)
	if _, err := reg.RegisterWithID("site", "The Site", []string{"https://site.example/cb"}, "", []string{"email", "name"}); err != nil {
		t.Fatal(err)
	}
	e := &requestEnv{t: t, reg: reg, sessions: NewSessionStore(), mux: http.NewServeMux()}
	e.mux.HandleFunc("GET /authorize", HandleAuthorize(reg, e.sessions, testIssuer, nil, nil))
	e.mux.HandleFunc("POST /device_authorization", HandleDeviceAuthorization(reg, e.sessions, NewDeviceStore(), testIssuer, nil))
	e.mux.HandleFunc("GET "+RequestPath, HandleSessionRequest(reg, e.sessions))
	return e
}

func (e *requestEnv) do(r *http.Request) (int, map[string]any) {
	e.t.Helper()
	rec := httptest.NewRecorder()
	e.mux.ServeHTTP(rec, r)
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		e.t.Fatalf("%d %s: %v", rec.Code, rec.Body, err)
	}
	return rec.Code, body
}

func (e *requestEnv) authorize(extra url.Values, change func(*http.Request)) (int, string) {
	e.t.Helper()
	q := url.Values{
		"client_id": {"site"}, "response_type": {"code"}, "scope": {"openid email"},
		"code_challenge": {"c"}, "parent_origin": {"https://site.example"},
	}
	for k, v := range extra {
		q[k] = v
	}
	r := httptest.NewRequest("GET", "/authorize?"+q.Encode(), nil)
	r.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0) Chrome/143\x01‮")
	r.Header.Set("X-Forwarded-For", "10.0.0.1, 203.0.113.7")
	if change != nil {
		change(r)
	}
	code, body := e.do(r)
	id, _ := body["session_id"].(string)
	return code, id
}

func (e *requestEnv) request(id string) (int, map[string]any) {
	e.t.Helper()
	return e.do(httptest.NewRequest("GET", RequestPath+"?session_id="+url.QueryEscape(id), nil))
}

func TestARequestIsStatedAsThisServerSawIt(t *testing.T) {
	e := newRequestEnv(t)
	if err := e.reg.SetPrivacyPolicy("site", "https://site.example/privacy"); err != nil {
		t.Fatal(err)
	}
	code, id := e.authorize(nil, nil)
	if code != http.StatusOK {
		t.Fatal(code)
	}
	code, got := e.request(id)
	if code != http.StatusOK {
		t.Fatal(code, got)
	}
	for k, want := range map[string]any{
		"session_id": id, "client_id": "site", "client_name": "The Site", "page": "https://site.example",
		"user_agent": "Mozilla/5.0 (Windows NT 10.0) Chrome/143", "ip": "203.0.113.7",
		"relays": []any{clients.DefaultRelay}, "requested_attributes": []any{"sub", "email"},
		"disclosure_vouchers": []any{}, "acr_values": "", "privacy_policy_url": "https://site.example/privacy",
	} {
		if !reflect.DeepEqual(got[k], want) {
			t.Errorf("%s: %#v, want %#v", k, got[k], want)
		}
	}
	if reqs, _ := got["attribute_requirements"].(map[string]any); reqs["email"] == nil {
		t.Errorf("requirements %v", got["attribute_requirements"])
	}
	if life := got["expires_at"].(float64) - got["created_at"].(float64); life != 300 {
		t.Errorf("lives %v s", life)
	}
	for _, k := range []string{"sealed", "device", "agent_name"} {
		if _, ok := got[k]; ok {
			t.Errorf("%s is there, and the request did not say it", k)
		}
	}
}

func TestOnlyAPendingRequestIsStated(t *testing.T) {
	e := newRequestEnv(t)
	_, id := e.authorize(nil, nil)
	_, late := e.authorize(nil, nil)
	for _, unknown := range []string{"", "x"} {
		if code, _ := e.request(unknown); code != http.StatusNotFound {
			t.Errorf("%q: %d", unknown, code)
		}
	}
	e.sessions.Complete(id, "acct", "code")
	if code, _ := e.request(id); code != http.StatusNotFound {
		t.Errorf("answered: %d", code)
	}
	e.sessions.mu.Lock()
	e.sessions.sessions[late].ExpiresAt = time.Now().Add(-time.Second)
	e.sessions.mu.Unlock()
	if code, _ := e.request(late); code != http.StatusNotFound {
		t.Errorf("over: %d", code)
	}
}

// A page that is not the client's is not shown, even where it may sign in.
func TestThePageIsOneOfTheClients(t *testing.T) {
	e := newRequestEnv(t)
	for name, c := range map[string]struct {
		q      url.Values
		header string
		want   string
	}{
		"a redirect":            {url.Values{"redirect_uri": {"https://site.example/cb"}}, "", "https://site.example"},
		"another page":          {url.Values{"parent_origin": {"https://evil.example"}}, "", ""},
		"a page calling itself": {nil, "https://evil.example", ""},
		"none":                  {url.Values{"parent_origin": {""}}, "", ""},
		"a lookalike":           {url.Values{"parent_origin": {"https://sitе.example"}}, "", ""},
		"our own page":          {url.Values{"parent_origin": {testIssuer}}, "", testIssuer},
	} {
		_, id := e.authorize(c.q, func(r *http.Request) {
			if c.header != "" {
				r.Header.Set("Origin", c.header)
			}
		})
		if _, got := e.request(id); got["page"] != c.want {
			t.Errorf("%s: page %v, want %q", name, got["page"], c.want)
		}
	}
}

func TestTheAddressIsTheOneOurProxySaw(t *testing.T) {
	for _, c := range []struct {
		fwd    []string
		remote string
		want   string
	}{
		{[]string{"203.0.113.7"}, "127.0.0.1:1", "203.0.113.7"},
		{[]string{"1.2.3.4", "203.0.113.7"}, "127.0.0.1:1", "203.0.113.7"},
		{[]string{"1.2.3.4, 2001:DB8::1"}, "127.0.0.1:1", "2001:db8::1"},
		{nil, "198.51.100.2:443", "198.51.100.2"},
		{[]string{"<b>not an address</b>"}, "127.0.0.1:1", ""},
	} {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = c.remote
		r.Header["X-Forwarded-For"] = c.fwd
		if got := callerAddress(r); got != c.want {
			t.Errorf("%v from %s: %q, want %q", c.fwd, c.remote, got, c.want)
		}
	}
}

func TestWhatThePageAsksToApprove(t *testing.T) {
	e := newRequestEnv(t)
	key := base64.RawURLEncoding.EncodeToString(append([]byte{4}, make([]byte, 64)...))
	for name, c := range map[string]struct {
		q    url.Values
		want map[string]any
	}{
		"no app":          {url.Values{"app_hosts": {""}}, map[string]any{"apps": []any{}}},
		"apps":            {url.Values{"app_hosts": {"a.example b.example:8445"}, "sdk_pub": {key}}, map[string]any{"apps": []any{"a.example", "b.example:8445"}, "sdk_pub": key}},
		"spend, no cap":   {url.Values{"app_hosts": {"a.example"}, "sdk_pub": {key}, "spend": {""}}, map[string]any{"apps": []any{"a.example"}, "sdk_pub": key, "spend": map[string]any{}}},
		"spend up to 500": {url.Values{"app_hosts": {"a.example"}, "sdk_pub": {key}, "spend": {"500"}}, map[string]any{"apps": []any{"a.example"}, "sdk_pub": key, "spend": map[string]any{"cap": 500.0}}},
		"spend nothing":   {url.Values{"app_hosts": {"a.example"}, "sdk_pub": {key}, "spend": {"0"}}, map[string]any{"apps": []any{"a.example"}, "sdk_pub": key, "spend": map[string]any{"cap": 0.0}}},
	} {
		code, id := e.authorize(c.q, nil)
		if _, got := e.request(id); code != http.StatusOK || !reflect.DeepEqual(got["sealed"], c.want) {
			t.Errorf("%s: %d %v, want %v", name, code, got["sealed"], c.want)
		}
	}
	for name, q := range map[string]url.Values{
		"a key alone":       {"sdk_pub": {key}},
		"a spend alone":     {"spend": {"5"}},
		"a spend, no app":   {"app_hosts": {""}, "spend": {"5"}},
		"no key":            {"app_hosts": {"a.example"}},
		"a short key":       {"app_hosts": {"a.example"}, "sdk_pub": {"BAAA"}},
		"a URL":             {"app_hosts": {"https://a.example"}, "sdk_pub": {key}},
		"a path":            {"app_hosts": {"a.example/x"}, "sdk_pub": {key}},
		"capitals":          {"app_hosts": {"A.example"}, "sdk_pub": {key}},
		"a negative spend":  {"app_hosts": {"a.example"}, "sdk_pub": {key}, "spend": {"-1"}},
		"a spend in words":  {"app_hosts": {"a.example"}, "sdk_pub": {key}, "spend": {"lots"}},
		"too many apps":     {"app_hosts": {strings.Repeat("a.example ", 17)}, "sdk_pub": {key}},
		"a very long host":  {"app_hosts": {strings.Repeat("a", 254)}, "sdk_pub": {key}},
		"a lookalike's dot": {"app_hosts": {"a․example"}, "sdk_pub": {key}},
	} {
		if code, _ := e.authorize(q, nil); code != http.StatusBadRequest {
			t.Errorf("%s: %d", name, code)
		}
	}
}

func TestADeviceRequestIsStated(t *testing.T) {
	e := newRequestEnv(t)
	r := httptest.NewRequest("POST", "/device_authorization", strings.NewReader(url.Values{
		"client_id": {"privasys-cli"}, "scope": {"openid"}, "code_challenge": {"c"}, "agent_name": {"An Agent"},
	}.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("User-Agent", "privasys-cli/1.0")
	r.Header.Set("X-Forwarded-For", "203.0.113.9")
	if code, body := e.do(r); code != http.StatusOK {
		t.Fatal(code, body)
	}
	var id string
	for id = range e.sessions.sessions {
	}
	_, got := e.request(id)
	for k, want := range map[string]any{
		"client_name": "Privasys CLI", "page": "", "privacy_policy_url": "", "device": true, "agent_name": "An Agent",
		"user_agent": "privasys-cli/1.0", "ip": "203.0.113.9", "sealed": map[string]any{"apps": []any{}},
		"requested_attributes": []any{"sub"},
	} {
		if !reflect.DeepEqual(got[k], want) {
			t.Errorf("%s: %#v, want %#v", k, got[k], want)
		}
	}
}

func TestTheRelaysOfAClientAreStated(t *testing.T) {
	e := newRequestEnv(t)
	own := "wss://relay.site.example/relay"
	if err := e.reg.SetRelays("site", []string{own}); err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("GET", "/authorize?client_id=site&response_type=code&code_challenge=c", nil)
	_, body := e.do(r)
	if !reflect.DeepEqual(body["relays"], []any{own}) {
		t.Errorf("/authorize: %v", body["relays"])
	}
	link, _ := url.Parse(body["qr_payload"].(string))
	raw, _ := base64.RawURLEncoding.DecodeString(link.Query().Get("p"))
	if !strings.Contains(string(raw), `"brokerUrl":"`+own+`"`) {
		t.Errorf("the code names another relay: %s", raw)
	}
	if _, got := e.request(body["session_id"].(string)); !reflect.DeepEqual(got["relays"], []any{own}) {
		t.Errorf("the request: %v", got["relays"])
	}
}

func TestCallerLimit(t *testing.T) {
	now := time.Unix(600, 0)
	l := newCallerLimit(2)
	l.now = func() time.Time { return now }
	for i, want := range []bool{true, true, false} {
		if got := l.allow("a"); got != want {
			t.Errorf("call %d: %t", i, got)
		}
	}
	if !l.allow("b") {
		t.Error("another address is refused")
	}
	now = now.Add(time.Minute)
	if !l.allow("a") {
		t.Error("the next minute is refused")
	}
}
