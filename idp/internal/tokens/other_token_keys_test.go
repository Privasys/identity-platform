// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package tokens

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func publicPEM(t *testing.T, pub *ecdsa.PublicKey) []byte {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
}

func jwksKids(t *testing.T, iss *Issuer) []string {
	t.Helper()
	rec := httptest.NewRecorder()
	iss.HandleJWKS(rec, httptest.NewRequest("GET", "/jwks", nil))
	var set struct {
		Keys []struct {
			Kid string `json:"kid"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &set); err != nil {
		t.Fatal(err)
	}
	var kids []string
	for _, k := range set.Keys {
		kids = append(kids, k.Kid)
	}
	return kids
}

// The token key is replaced in three steps (announce, switch, retire), and at
// no step does a token in use stop verifying or a verifier lack a key.
func TestTokenKeyIsReplacedWithoutAGap(t *testing.T) {
	dir := t.TempDir()
	keyPath, othersPath := filepath.Join(dir, "signing-key.pem"), filepath.Join(dir, "other-token-keys.pem")
	nextPath := filepath.Join(dir, "next.pem")
	first := sha256.Sum256([]byte("privasys-idp test: first token key"))
	next := sha256.Sum256([]byte("privasys-idp test: next token key"))
	writeKeyWithScalar(t, keyPath, first[:])
	writeKeyWithScalar(t, nextPath, next[:])
	nextIss, err := NewIssuer(nextPath, "https://privasys.id")
	if err != nil {
		t.Fatal(err)
	}

	// 1. Announce: the first key signs, the next key is already published.
	iss, err := NewIssuer(keyPath, "https://privasys.id")
	if err != nil {
		t.Fatal(err)
	}
	firstKid, firstPub := iss.keyID, publicPEM(t, iss.PublicKey())
	if err := os.WriteFile(othersPath, publicPEM(t, nextIss.PublicKey()), 0o644); err != nil {
		t.Fatal(err)
	}
	kids, err := iss.UseOtherTokenKeys(othersPath)
	if err != nil || len(kids) != 1 || kids[0] != nextIss.keyID {
		t.Fatalf("announce: %v, %v", kids, err)
	}
	if got := jwksKids(t, iss); len(got) != 2 || got[0] != firstKid || got[1] != nextIss.keyID {
		t.Fatalf("announce: JWKS kids = %v", got)
	}
	oldToken, err := iss.IssueAccessToken("acct-1", PlatformAudience, nil, nil)
	if err != nil {
		t.Fatal(err)
	}

	// 2. Switch: the next key signs; the first key's public half is listed.
	// The file may still list the next key too: a key the IdP already
	// publishes is skipped.
	if err := os.WriteFile(othersPath, append(publicPEM(t, nextIss.PublicKey()), firstPub...), 0o644); err != nil {
		t.Fatal(err)
	}
	iss, err = NewIssuer(nextPath, "https://privasys.id")
	if err != nil {
		t.Fatal(err)
	}
	kids, err = iss.UseOtherTokenKeys(othersPath)
	if err != nil || len(kids) != 1 || kids[0] != firstKid {
		t.Fatalf("switch: %v, %v", kids, err)
	}
	if got := jwksKids(t, iss); len(got) != 2 || got[0] != iss.keyID || got[1] != firstKid {
		t.Fatalf("switch: JWKS kids = %v", got)
	}
	if claims, err := iss.VerifyAccessToken(oldToken); err != nil || claims["sub"] != "acct-1" {
		t.Fatalf("switch: a token issued before it no longer verifies: %v", err)
	}
	newToken, _ := iss.IssueAccessToken("acct-1", PlatformAudience, nil, nil)
	if _, err := iss.VerifyAccessToken(newToken); err != nil {
		t.Fatalf("switch: a token of the next key does not verify: %v", err)
	}

	// 3. Retire: the first key is taken out; its tokens stop verifying.
	if err := os.WriteFile(othersPath, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	iss, err = NewIssuer(nextPath, "https://privasys.id")
	if err != nil {
		t.Fatal(err)
	}
	if kids, err := iss.UseOtherTokenKeys(othersPath); err != nil || len(kids) != 0 {
		t.Fatalf("retire: %v, %v", kids, err)
	}
	if got := jwksKids(t, iss); len(got) != 1 || got[0] != iss.keyID {
		t.Fatalf("retire: JWKS kids = %v", got)
	}
	if _, err := iss.VerifyAccessToken(oldToken); err == nil {
		t.Fatal("retire: a token of the retired key still verifies")
	}
	if _, err := iss.VerifyAccessToken(newToken); err != nil {
		t.Fatalf("retire: %v", err)
	}
}

// A token that names a listed key but was signed by another key is refused:
// the key ID chooses the key to check against, it proves nothing.
func TestOtherTokenKeyIDProvesNothing(t *testing.T) {
	dir := t.TempDir()
	iss, err := NewIssuer(filepath.Join(dir, "k.pem"), "https://privasys.id")
	if err != nil {
		t.Fatal(err)
	}
	listed, _ := NewIssuer(filepath.Join(dir, "listed.pem"), "https://privasys.id")
	attacker, _ := NewIssuer(filepath.Join(dir, "attacker.pem"), "https://privasys.id")
	othersPath := filepath.Join(dir, "others.pem")
	os.WriteFile(othersPath, publicPEM(t, listed.PublicKey()), 0o644)
	if _, err := iss.UseOtherTokenKeys(othersPath); err != nil {
		t.Fatal(err)
	}
	// Signed by the attacker's key, naming the listed key, then the token key.
	for _, kid := range []string{listed.keyID, iss.keyID, "", "unknown"} {
		attacker.keyID = kid
		forged, _ := attacker.IssueAccessToken("acct-1", PlatformAudience, nil, nil)
		if _, err := iss.VerifyAccessToken(forged); err == nil {
			t.Fatalf("a token signed by an unlisted key, naming %q, verified", kid)
		}
	}
}

// The file holds public keys only, and a file that is configured must exist.
func TestOtherTokenKeysFileRules(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "k.pem")
	iss, err := NewIssuer(keyPath, "https://privasys.id")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := iss.UseOtherTokenKeys(filepath.Join(dir, "missing.pem")); err == nil {
		t.Fatal("a missing file was accepted")
	}
	// A private key in the file: the whole file is refused.
	other, _ := NewIssuer(filepath.Join(dir, "other.pem"), "https://privasys.id")
	private, _ := os.ReadFile(filepath.Join(dir, "other.pem"))
	mixed := filepath.Join(dir, "mixed.pem")
	os.WriteFile(mixed, append(publicPEM(t, other.PublicKey()), private...), 0o644)
	if _, err := iss.UseOtherTokenKeys(mixed); err == nil || !strings.Contains(err.Error(), "only PUBLIC KEY blocks") {
		t.Fatalf("a file holding a private key: %v", err)
	}
	if len(iss.otherTokenKeys) != 0 {
		t.Fatal("keys were taken from a refused file")
	}
	// The IdP's own token key and a repeated key are skipped.
	twice := filepath.Join(dir, "twice.pem")
	p := publicPEM(t, other.PublicKey())
	os.WriteFile(twice, append(append(publicPEM(t, iss.PublicKey()), p...), p...), 0o644)
	if kids, err := iss.UseOtherTokenKeys(twice); err != nil || len(kids) != 1 || kids[0] != other.keyID {
		t.Fatalf("own and repeated keys: %v, %v", kids, err)
	}
}
