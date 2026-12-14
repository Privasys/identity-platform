// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package relay

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

// A send carries the push service's access token when one is configured, and
// no Authorization header at all when none is.
func TestNotifyAuthenticatesToThePushService(t *testing.T) {
	for _, token := range []string{"", "tok-123"} {
		var got []string
		expo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			got = r.Header.Values("Authorization")
			w.Write([]byte(`{"data":{"status":"ok"}}`))
		}))
		body := `{"pushToken":"ExponentPushToken[x]","sessionId":"s","rpId":"privasys.id"}`
		rec := httptest.NewRecorder()
		HandleNotify(rec, httptest.NewRequest(http.MethodPost, "/notify", strings.NewReader(body)), expo.URL, token)
		expo.Close()
		if rec.Code != http.StatusOK {
			t.Fatalf("token %q: status %d %s", token, rec.Code, rec.Body)
		}
		if token == "" && len(got) != 0 {
			t.Fatalf("no token configured, yet sent %v", got)
		}
		if token != "" && (len(got) != 1 || got[0] != "Bearer "+token) {
			t.Fatalf("Authorization = %v", got)
		}
		if strings.Contains(rec.Body.String(), "tok-123") {
			t.Fatal("the access token reached the caller")
		}
	}
}

// A refusal by the push service is reported to the caller without its body.
func TestNotifyReportsARefusalWithoutItsBody(t *testing.T) {
	expo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		w.Write([]byte(`{"errors":[{"code":"AUTHENTICATION_ERROR","message":"secret detail"}]}`))
	}))
	defer expo.Close()
	body := `{"pushToken":"ExponentPushToken[x]","sessionId":"s","rpId":"privasys.id"}`
	rec := httptest.NewRecorder()
	HandleNotify(rec, httptest.NewRequest(http.MethodPost, "/notify", strings.NewReader(body)), expo.URL, "bad")
	if rec.Code != http.StatusBadGateway || strings.Contains(rec.Body.String(), "secret detail") {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
}

// expiresIn becomes the push's expiresAt on the broker's own clock, and its
// ttl; a push without it carries neither; one out of range is refused.
func TestNotifyCarriesWhenTheRequestEnds(t *testing.T) {
	var sent map[string]interface{}
	expo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sent = nil
		json.NewDecoder(r.Body).Decode(&sent)
		w.Write([]byte(`{"data":{"status":"ok"}}`))
	}))
	defer expo.Close()
	notify := func(extra string) *httptest.ResponseRecorder {
		body := `{"pushToken":"ExponentPushToken[x]","sessionId":"s","rpId":"privasys.id"` + extra + `}`
		rec := httptest.NewRecorder()
		HandleNotify(rec, httptest.NewRequest(http.MethodPost, "/notify", strings.NewReader(body)), expo.URL, "")
		return rec
	}

	before := time.Now().Unix()
	if rec := notify(`,"expiresIn":90`); rec.Code != http.StatusOK {
		t.Fatalf("status %d %s", rec.Code, rec.Body)
	}
	after := time.Now().Unix()
	data, _ := sent["data"].(map[string]interface{})
	at, err := strconv.ParseInt(fmt.Sprint(data["expiresAt"]), 10, 64)
	if err != nil || at < before+90 || at > after+90 {
		t.Fatalf("expiresAt %v", data["expiresAt"])
	}
	if ttl, _ := sent["ttl"].(float64); ttl != 90 {
		t.Fatalf("ttl %v", sent["ttl"])
	}

	if rec := notify(""); rec.Code != http.StatusOK {
		t.Fatalf("status %d", rec.Code)
	}
	data, _ = sent["data"].(map[string]interface{})
	if _, ok := data["expiresAt"]; ok || sent["ttl"] != nil {
		t.Fatalf("expiry without expiresIn: %v", sent)
	}

	for _, bad := range []string{`0`, `-5`, `901`, `1.5`, `"60"`, `null`} {
		sent = nil
		rec := notify(`,"expiresIn":` + bad)
		if bad == `null` {
			// null is the field left out.
			if rec.Code != http.StatusOK {
				t.Errorf("null: status %d", rec.Code)
			}
			continue
		}
		if rec.Code != http.StatusBadRequest || sent != nil {
			t.Errorf("expiresIn %s: status %d, pushed %v", bad, rec.Code, sent != nil)
		}
	}
}
