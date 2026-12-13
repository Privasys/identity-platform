// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package revoke

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/Privasys/idp/internal/f5/holders"
	"github.com/Privasys/idp/internal/f5/jose"
	"github.com/Privasys/idp/internal/store"
)

func derive(p string) []byte {
	h := sha256.Sum256([]byte("test-root/" + p))
	return h[:]
}

func testKey(t *testing.T) *Key {
	k, err := NewKey(derive)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestKeyIsStable(t *testing.T) {
	a, b := testKey(t), testKey(t)
	if a.Kid() != b.Kid() {
		t.Fatal("the derived key changed")
	}
}

// checkRequest applies the verifier's contract (14103ba) to a request.
func checkRequest(t *testing.T, k *Key, aud, tok string, now time.Time) []Entry {
	t.Helper()
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		t.Fatal("not compact")
	}
	hb, _ := jose.UnB64(parts[0])
	var hdr map[string]any
	json.Unmarshal(hb, &hdr)
	if len(hdr) != 3 || hdr["alg"] != "ES256" || hdr["typ"] != Typ || hdr["kid"] != k.Kid() {
		t.Fatalf("header %v", hdr)
	}
	// The key as published.
	rec := httptest.NewRecorder()
	k.HandleJWKS(rec, httptest.NewRequest("GET", "/revocation/jwks", nil))
	var set struct{ Keys []jose.JWK }
	json.Unmarshal(rec.Body.Bytes(), &set)
	if len(set.Keys) != 1 || set.Keys[0].Kid != k.Kid() {
		t.Fatalf("jwks %s", rec.Body.String())
	}
	pub, err := set.Keys[0].Public()
	if err != nil {
		t.Fatal(err)
	}
	var p struct {
		Iss    string  `json:"iss"`
		Aud    string  `json:"aud"`
		Iat    int64   `json:"iat"`
		Exp    int64   `json:"exp"`
		Jti    string  `json:"jti"`
		Revoke []Entry `json:"revoke"`
	}
	parsed, err := jose.VerifyWith(tok, pub, Typ, nil)
	if err != nil {
		t.Fatal(err)
	}
	var all map[string]any
	json.Unmarshal(parsed.Payload, &all)
	keys := []string{}
	for k := range all {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if strings.Join(keys, ",") != "aud,exp,iat,iss,jti,revoke" {
		t.Fatalf("payload members %v", keys)
	}
	json.Unmarshal(parsed.Payload, &p)
	if p.Iss != Iss || p.Aud != aud || p.Exp <= p.Iat || p.Exp-p.Iat > 300 || p.Jti == "" || len(p.Jti) > 128 {
		t.Fatalf("payload %+v", p)
	}
	if d := now.Unix() - p.Iat; d < -60 || d > 300 {
		t.Fatalf("iat %d", p.Iat)
	}
	return p.Revoke
}

func TestRequestShape(t *testing.T) {
	k := testKey(t)
	now := time.Now()
	tok, err := k.Request("https://verifier.example", []Entry{{"https://verifier.example/status/i1/0", 5}}, now)
	if err != nil {
		t.Fatal(err)
	}
	if got := checkRequest(t, k, "https://verifier.example", tok, now); len(got) != 1 || got[0].Idx != 5 {
		t.Fatalf("entries %v", got)
	}
	if _, err := k.Request("x", nil, now); err == nil {
		t.Fatal("empty request signed")
	}
}

func TestSenderOutcomes(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "idp.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	hs, _ := holders.New(db.DB)
	for i, tp := range []string{"a", "b", "c"} {
		hs.Accept(holders.Key{Thumbprint: tp, UserID: "u", ClientID: "app", JWK: "{}", StatusURI: "https://v/status/i1/0", StatusIdx: int64(i), DeviceTag: "tag-0123456789abcdef"}, "")
	}
	hs.RemoveUser("u")

	k := testKey(t)
	mode := 503
	var got [][]Entry
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/status/revoke" || r.Header.Get("Content-Type") != "application/jwt" {
			http.Error(w, "bad", 404)
			return
		}
		b, _ := io.ReadAll(r.Body)
		entries := checkRequest(t, k, "https://verifier.example", string(bytes.TrimSpace(b)), time.Now())
		got = append(got, entries)
		switch {
		case mode == 400 && len(entries) > 1:
			w.WriteHeader(400)
		case mode == 400 && entries[0].Idx == 1:
			w.WriteHeader(400)
		case mode == 400 || mode == 200:
			w.Write([]byte(`{"revoked":1}`))
		default:
			w.WriteHeader(mode)
		}
	}))
	defer srv.Close()
	s := &Sender{Key: k, Store: hs, Verifier: "https://verifier.example", Client: srv.Client()}
	// Route the verifier origin to the test server.
	s.Client.Transport = rewrite{srv.URL}

	s.Once(context.Background()) // 503: stays queued
	if rs, _ := hs.Pending(10); len(rs) != 3 {
		t.Fatalf("after 503: %d pending", len(rs))
	}
	mode = 400 // index 1 is bad: the batch is split, the others go through
	s.Once(context.Background())
	if rs, _ := hs.Pending(10); len(rs) != 0 {
		t.Fatalf("after 400 split: %+v", rs)
	}
	if len(got) != 1+1+3 {
		t.Fatalf("requests %d", len(got))
	}
}

type rewrite struct{ base string }

func (r rewrite) RoundTrip(req *http.Request) (*http.Response, error) {
	u := *req.URL
	nu, _ := req.URL.Parse(r.base + u.Path)
	req2 := req.Clone(req.Context())
	req2.URL = nu
	req2.Host = nu.Host
	return http.DefaultTransport.RoundTrip(req2)
}
