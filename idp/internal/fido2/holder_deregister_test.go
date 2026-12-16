// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package fido2

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"

	"github.com/Privasys/idp/internal/f5/holders"
	"github.com/Privasys/idp/internal/store"
	"github.com/Privasys/idp/internal/tokens"
)

type deregRig struct {
	t      *testing.T
	h      *Handler
	db     *store.DB
	hs     *holders.Store
	issuer *tokens.Issuer
	key    *ecdsa.PrivateKey
	credID []byte
}

func newDeregRig(t *testing.T) *deregRig {
	t.Helper()
	dir := t.TempDir()
	db, err := store.Open(filepath.Join(dir, "idp.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	h, err := NewHandler(Config{RPID: "privasys.id", RPDisplayName: "Privasys", RPOrigins: []string{"https://privasys.id"}, DB: db})
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := tokens.NewIssuer(filepath.Join(dir, "signing.pem"), "https://privasys.id")
	if err != nil {
		t.Fatal(err)
	}
	hs, err := holders.New(db.DB)
	if err != nil {
		t.Fatal(err)
	}
	// The admin, with one passkey.
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	credID := []byte("admin-credential")
	cose, _ := cbor.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: pad32(key.X.Bytes()), -3: pad32(key.Y.Bytes())})
	if err := db.EnsureUser("admin"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO credentials (credential_id, user_id, public_key, aaguid, sign_count, attestation_type, device_tag)
		VALUES (?, 'admin', ?, '', 0, 'none', '')`, base64.RawURLEncoding.EncodeToString(credID), cose); err != nil {
		t.Fatal(err)
	}
	// The account's holder keys: two apps, and someone else's.
	for _, k := range []holders.Key{
		{Thumbprint: "v1", UserID: "victim", ClientID: "app-1", JWK: "{}", DeviceTag: "p"},
		{Thumbprint: "v2", UserID: "victim", ClientID: "app-2", JWK: "{}", DeviceTag: "p"},
		{Thumbprint: "o1", UserID: "other", ClientID: "app-1", JWK: "{}", DeviceTag: "q"},
	} {
		if _, err := hs.Accept(k, ""); err != nil {
			t.Fatal(err)
		}
	}
	return &deregRig{t: t, h: h, db: db, hs: hs, issuer: issuer, key: key, credID: credID}
}

func (g *deregRig) token(aud string, roles ...string) string {
	tok, err := g.issuer.IssueAccessTokenAsserted("admin-sub", aud, "", roles, nil, tokens.Asserted{Account: "admin"}, time.Hour)
	if err != nil {
		g.t.Fatal(err)
	}
	return tok
}

func (g *deregRig) begin(tok string, body string) (int, map[string]any) {
	req := httptest.NewRequest("POST", "/admin/holder-keys/deregister/begin", strings.NewReader(body))
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	rec := httptest.NewRecorder()
	g.h.HolderDeregisterBegin(g.issuer, g.hs)(rec, req)
	var out map[string]any
	json.NewDecoder(rec.Body).Decode(&out)
	return rec.Code, out
}

// sign answers the challenge of a begin with the admin's passkey.
func (g *deregRig) sign(begin map[string]any) []byte {
	challenge := begin["publicKey"].(map[string]any)["challenge"].(string)
	clientData, _ := json.Marshal(map[string]any{"type": "webauthn.get", "challenge": challenge, "origin": "https://privasys.id"})
	rpHash := sha256.Sum256([]byte("privasys.id"))
	authData := append(append([]byte{}, rpHash[:]...), 0x05, 0, 0, 0, 1)
	cdHash := sha256.Sum256(clientData)
	digest := sha256.Sum256(append(append([]byte{}, authData...), cdHash[:]...))
	sig, _ := ecdsa.SignASN1(rand.Reader, g.key, digest[:])
	enc := base64.RawURLEncoding.EncodeToString
	out, _ := json.Marshal(map[string]any{
		"id": enc(g.credID), "rawId": enc(g.credID), "type": "public-key",
		"response": map[string]any{
			"authenticatorData": enc(authData), "clientDataJSON": enc(clientData),
			"signature": enc(sig), "userHandle": enc([]byte("admin")),
		},
	})
	return out
}

func (g *deregRig) complete(op string, assertion []byte) (int, string) {
	req := httptest.NewRequest("POST", "/admin/holder-keys/deregister/complete?op="+op, bytes.NewReader(assertion))
	rec := httptest.NewRecorder()
	g.h.HolderDeregisterComplete(g.hs)(rec, req)
	return rec.Code, strings.TrimSpace(rec.Body.String())
}

func (g *deregRig) live(user, client string) int {
	n, err := g.hs.Live(user, client)
	if err != nil {
		g.t.Fatal(err)
	}
	return n
}

func TestHolderDeregisterOneApp(t *testing.T) {
	g := newDeregRig(t)
	code, begin := g.begin(g.token(tokens.PlatformAudience, holderDeregisterRole),
		`{"user_id":"victim","client_id":"app-1","reason":"fraud report 42"}`)
	if code != http.StatusOK || begin["live"].(float64) != 1 {
		t.Fatalf("begin: %d %v", code, begin)
	}
	op := begin["op"].(string)
	if code, body := g.complete(op, g.sign(begin)); code != http.StatusOK || body != `{"removed":1}` {
		t.Fatalf("complete: %d %s", code, body)
	}
	if g.live("victim", "app-1") != 0 || g.live("victim", "app-2") != 1 || g.live("other", "") != 1 {
		t.Fatal("removed the wrong keys")
	}
	// Single use.
	if code, _ := g.complete(op, g.sign(begin)); code != http.StatusBadRequest {
		t.Fatalf("a replay: %d", code)
	}
	var admin, user, client, reason string
	var removed int
	if err := g.db.QueryRow(`SELECT admin, user_id, client_id, reason, removed FROM holder_key_deregistrations`).
		Scan(&admin, &user, &client, &reason, &removed); err != nil {
		t.Fatal(err)
	}
	if admin != "admin" || user != "victim" || client != "app-1" || reason != "fraud report 42" || removed != 1 {
		t.Fatalf("audit %s %s %s %q %d", admin, user, client, reason, removed)
	}
}

func TestHolderDeregisterEveryApp(t *testing.T) {
	g := newDeregRig(t)
	_, begin := g.begin(g.token(tokens.PlatformAudience, holderDeregisterRole), `{"user_id":"victim","reason":"device stolen"}`)
	if code, body := g.complete(begin["op"].(string), g.sign(begin)); code != http.StatusOK || body != `{"removed":2}` {
		t.Fatalf("complete: %d %s", code, body)
	}
	if g.live("victim", "") != 0 || g.live("other", "") != 1 {
		t.Fatal("removed the wrong keys")
	}
}

func TestHolderDeregisterRefusals(t *testing.T) {
	g := newDeregRig(t)
	good := `{"user_id":"victim","reason":"fraud"}`
	for name, tc := range map[string]struct {
		tok, body string
		want      int
	}{
		"no token":                  {"", good, http.StatusUnauthorized},
		"no admin role":             {g.token(tokens.PlatformAudience), good, http.StatusUnauthorized},
		"another role":              {g.token(tokens.PlatformAudience, tokens.PlatformAudience+":manager"), good, http.StatusUnauthorized},
		"the test platform's admin": {g.token("privasys-platform-test", "privasys-platform-test:admin"), good, http.StatusUnauthorized},
		"an app's token":            {g.token("app:"+strings.Repeat("ab", 16), holderDeregisterRole), good, http.StatusUnauthorized},
		"no user":                   {g.token(tokens.PlatformAudience, holderDeregisterRole), `{"reason":"x"}`, http.StatusBadRequest},
		"no reason":                 {g.token(tokens.PlatformAudience, holderDeregisterRole), `{"user_id":"victim"}`, http.StatusBadRequest},
		"a reason with a bidi mark": {g.token(tokens.PlatformAudience, holderDeregisterRole), `{"user_id":"victim","reason":"a‮b"}`, http.StatusBadRequest},
		"an unknown field":          {g.token(tokens.PlatformAudience, holderDeregisterRole), `{"user_id":"victim","reason":"x","source":"github"}`, http.StatusBadRequest},
	} {
		if code, _ := g.begin(tc.tok, tc.body); code != tc.want {
			t.Errorf("%s: %d, want %d", name, code, tc.want)
		}
	}
	if g.live("victim", "") != 2 {
		t.Fatal("a refused request removed keys")
	}
	// An assertion over one operation does not complete another.
	tok := g.token(tokens.PlatformAudience, holderDeregisterRole)
	_, a := g.begin(tok, `{"user_id":"victim","client_id":"app-1","reason":"x"}`)
	_, b := g.begin(tok, `{"user_id":"victim","reason":"x"}`)
	if code, _ := g.complete(b["op"].(string), g.sign(a)); code == http.StatusOK {
		t.Fatal("an assertion over another operation was accepted")
	}
	if g.live("victim", "") != 2 {
		t.Fatal("a mismatched assertion removed keys")
	}
	// The operation binds every field.
	base := holderDeregisterChallenge("admin", "victim", "app-1", "x", "n", 100)
	for name, other := range map[string][32]byte{
		"admin":  holderDeregisterChallenge("admin2", "victim", "app-1", "x", "n", 100),
		"user":   holderDeregisterChallenge("admin", "victim2", "app-1", "x", "n", 100),
		"app":    holderDeregisterChallenge("admin", "victim", "", "x", "n", 100),
		"reason": holderDeregisterChallenge("admin", "victim", "app-1", "y", "n", 100),
		"nonce":  holderDeregisterChallenge("admin", "victim", "app-1", "x", "m", 100),
		"exp":    holderDeregisterChallenge("admin", "victim", "app-1", "x", "n", 101),
	} {
		if other == base {
			t.Errorf("the challenge does not bind the %s", name)
		}
	}
}
