// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package sessions

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Privasys/idp/internal/store"
	"github.com/Privasys/idp/internal/tokens"
)

// The voucher's subject is what an enclave asserts as X-Privasys-Sub, so the
// IdP co-signs only the subject the session's client sees: the account id in
// the shared sector, the client's own subject otherwise.
func TestTheVoucherCarriesTheClientsSubject(t *testing.T) {
	dir := t.TempDir()
	db, err := store.Open(filepath.Join(dir, "idp.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	iss, err := tokens.NewIssuer(filepath.Join(dir, "k.pem"), "https://privasys.id")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("INSERT INTO users (user_id) VALUES ('acct-1')"); err != nil {
		t.Fatal(err)
	}
	s, err := New(db)
	if err != nil {
		t.Fatal(err)
	}
	sectors := map[string]string{"site": "site", "privasys-platform": ""}
	s.SetSectorResolver(func(c string) string { return sectors[c] })
	const siteApp = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	s.SetAppsResolver(func(c string) []string {
		if c == "site" {
			return []string{siteApp}
		}
		return nil
	})

	hw, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	hwPub := elliptic.Marshal(elliptic.P256(), hw.PublicKey.X, hw.PublicKey.Y)
	s.SetPasskeysResolver(func(string) ([][]byte, error) { return [][]byte{hwPub}, nil })
	put := func(client, sub, app string) error {
		sess, err := s.FindOrCreateForApp("acct-1", client, "", time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		now := uint64(time.Now().Unix())
		payload, err := EncAuthCanonicalCBOR(&EncAuth{
			V: 1, Sub: sub, SID: sess.SID,
			WorkloadDigest: bytes32(1), EncMeas: bytes32(2), EncPub: sec1Pub(), QuoteHash: bytes32(3),
			NotBefore: now - 10, NotAfter: now + 3600, HwPub: hwPub,
		})
		if err != nil {
			t.Fatal(err)
		}
		d := sha256.Sum256(payload)
		r, sv, _ := ecdsa.Sign(rand.Reader, hw, d[:])
		sig := make([]byte, 64)
		r.FillBytes(sig[:32])
		sv.FillBytes(sig[32:])
		_, err = s.PutEncAuth("acct-1", app, payload, sig, "app.example", iss)
		return err
	}

	siteSub := iss.SubjectFor("acct-1", "site")
	if err := put("site", "acct-1", siteApp); err == nil || !strings.Contains(err.Error(), "subject") {
		t.Fatalf("a voucher naming the account to an own-sector client: %v, want refused", err)
	}
	if err := put("site", siteSub, siteApp); err != nil {
		t.Fatalf("a voucher with the client's subject for its own app: %v", err)
	}
	// Another app claiming the client's id is never handed its subject.
	if err := put("site", siteSub, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"); !errors.Is(err, ErrAppNotOfClient) {
		t.Fatalf("a voucher with the client's subject for another app: %v, want ErrAppNotOfClient", err)
	}
	if err := put("site", siteSub, ""); !errors.Is(err, ErrAppNotOfClient) {
		t.Fatalf("a voucher with the client's subject and no app: %v, want ErrAppNotOfClient", err)
	}
	// The same app id written as a UUID is the same app.
	if err := put("site", siteSub, "AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA"); err != nil {
		t.Fatalf("a dashed app id: %v", err)
	}
	if err := put("privasys-platform", "acct-1", ""); err != nil {
		t.Fatalf("a shared-sector voucher with the account id: %v", err)
	}
	if err := put("privasys-platform", siteSub, ""); err == nil {
		t.Fatal("a shared-sector voucher accepted another sector's subject")
	}
	// A voucher signed by a key that is none of the identity's passkeys.
	s.SetPasskeysResolver(func(string) ([][]byte, error) { return [][]byte{sec1Pub()}, nil })
	if err := put("privasys-platform", "acct-1", ""); !errors.Is(err, ErrNotAPasskey) {
		t.Fatalf("a voucher by a stranger's key: %v, want ErrNotAPasskey", err)
	}
}

// An API key minted for a client with its own subjects names the user as
// that client does, and is addressed to it; for a legacy client, or none, it
// is the account as before.
func TestAnAPIKeyForAClientCarriesItsSubject(t *testing.T) {
	dir := t.TempDir()
	db, err := store.Open(filepath.Join(dir, "idp.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	iss, _ := tokens.NewIssuer(filepath.Join(dir, "k.pem"), "https://privasys.id")
	if _, err := db.Exec("INSERT INTO users (user_id) VALUES ('acct-1')"); err != nil {
		t.Fatal(err)
	}
	s, _ := New(db)
	s.SetSectorResolver(func(c string) string {
		switch c {
		case "privasys-drive":
			return "privasys-drive"
		case "privasys-platform":
			return ""
		}
		return tokens.UnusableSector
	})
	s.SetWalletSessionResolver(func(tok string) (string, bool) { return "acct-1", tok == "good-wallet-session" })
	at, _ := iss.IssueAccessTokenWithSID("acct-1", "privasys-platform", "", nil, nil)
	call := func(bearer, body string) (int, map[string]interface{}, string) {
		req := httptest.NewRequest("POST", "/api-keys", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+bearer)
		rec := httptest.NewRecorder()
		s.HandleCreateAPIKey(iss, "privasys-platform")(rec, req)
		var out struct {
			SID       string
			Token     string
			ExpiresAt int64 `json:"expires_at"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		var c map[string]interface{}
		if parts := strings.Split(out.Token, "."); len(parts) == 3 {
			raw, _ := base64.RawURLEncoding.DecodeString(parts[1])
			_ = json.Unmarshal(raw, &c)
		}
		return rec.Code, c, out.SID
	}
	origin := func(sid string) (string, string) {
		var via, client string
		_ = db.QueryRow("SELECT minted_via, key_client FROM sessions WHERE sid = ?", sid).Scan(&via, &client)
		return via, client
	}

	// The holder's wallet gets their Drive subject, for 30 days, recorded.
	code, drive, sid := call("wallet:good-wallet-session", `{"client_id":"privasys-drive"}`)
	if code != http.StatusCreated || drive["sub"] != iss.SubjectFor("acct-1", "privasys-drive") || drive["aud"] != "privasys-drive" {
		t.Fatalf("drive key from the wallet: %d sub %v aud %v", code, drive["sub"], drive["aud"])
	}
	if _, has := drive["privasys_account"]; has {
		t.Fatal("a client key carries the account id")
	}
	if life := int64(drive["exp"].(float64)) - int64(drive["iat"].(float64)); life != int64(OwnSubjectKeyTTL.Seconds()) {
		t.Fatalf("an own-subject key lives %d s", life)
	}
	if via, client := origin(sid); via != "wallet" || client != "privasys-drive" {
		t.Fatalf("origin recorded: %q %q", via, client)
	}

	// A website's platform token cannot turn into a key at another site.
	if code, _, _ := call(at, `{"client_id":"privasys-drive"}`); code != http.StatusForbidden {
		t.Fatalf("a Drive key from a platform token: %d", code)
	}
	// An unknown client is refused plainly.
	if code, _, _ := call(at, `{"client_id":"nobody"}`); code != http.StatusBadRequest {
		t.Fatalf("an unknown client: %d", code)
	}
	if code, _, _ := call("wallet:good-wallet-session", `{"client_id":"nobody"}`); code != http.StatusBadRequest {
		t.Fatalf("an unknown client from the wallet: %d", code)
	}
	// A shared client keeps its year-long account key, from either bearer.
	code, legacy, sid := call(at, `{"client_id":"privasys-platform"}`)
	if code != http.StatusCreated || legacy["sub"] != "acct-1" || legacy["privasys_account"] != "acct-1" {
		t.Fatalf("legacy key: %d %v", code, legacy)
	}
	if via, client := origin(sid); via != "platform" || client != "" {
		t.Fatalf("legacy origin recorded: %q %q", via, client)
	}
}

// The wallet uploads its sign-in voucher through POST /sessions/encauth,
// which allocates the sid first. That path must check the voucher against the
// authenticated account like the direct PUT does, not against the voucher's
// own sub: for a client with its own subjects the two differ.
func TestThePostedVoucherCarriesTheClientsSubject(t *testing.T) {
	dir := t.TempDir()
	db, err := store.Open(filepath.Join(dir, "idp.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	iss, err := tokens.NewIssuer(filepath.Join(dir, "k.pem"), "https://privasys.id")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("INSERT INTO users (user_id) VALUES ('acct-1')"); err != nil {
		t.Fatal(err)
	}
	s, err := New(db)
	if err != nil {
		t.Fatal(err)
	}
	s.SetSectorResolver(func(c string) string {
		if c == "site" {
			return "site"
		}
		return ""
	})
	s.SetWalletSessionResolver(func(token string) (string, bool) { return "acct-1", token == "tok" })
	s.SetAppsResolver(func(c string) []string {
		if c == "site" {
			return []string{"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}
		}
		return nil
	})

	hw, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	hwPub := elliptic.Marshal(elliptic.P256(), hw.PublicKey.X, hw.PublicKey.Y)
	s.SetPasskeysResolver(func(string) ([][]byte, error) { return [][]byte{hwPub}, nil })
	post := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("POST", "/sessions/encauth", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer wallet:tok")
		rec := httptest.NewRecorder()
		s.HandlePostEncAuth(iss)(rec, req)
		return rec
	}
	upload := func(client, sub string) *httptest.ResponseRecorder {
		rec := post(`{"client_id":"` + client + `"}`)
		if rec.Code != http.StatusOK {
			t.Fatalf("allocate: %d %s", rec.Code, rec.Body.String())
		}
		var alloc struct{ SID string }
		_ = json.Unmarshal(rec.Body.Bytes(), &alloc)
		now := uint64(time.Now().Unix())
		payload, err := EncAuthCanonicalCBOR(&EncAuth{
			V: 1, Sub: sub, SID: alloc.SID,
			WorkloadDigest: bytes32(1), EncMeas: bytes32(2), EncPub: sec1Pub(), QuoteHash: bytes32(3),
			NotBefore: now - 10, NotAfter: now + 3600, HwPub: hwPub,
		})
		if err != nil {
			t.Fatal(err)
		}
		d := sha256.Sum256(payload)
		r, sv, _ := ecdsa.Sign(rand.Reader, hw, d[:])
		sig := make([]byte, 64)
		r.FillBytes(sig[:32])
		sv.FillBytes(sig[32:])
		return post(`{"client_id":"` + client + `","app_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","host":"app.example","payload":"` +
			base64.RawURLEncoding.EncodeToString(payload) + `","hw_sig":"` + base64.RawURLEncoding.EncodeToString(sig) + `"}`)
	}

	if rec := upload("site", iss.SubjectFor("acct-1", "site")); rec.Code != http.StatusOK {
		t.Fatalf("a posted voucher with the client's subject: %d %s", rec.Code, rec.Body.String())
	}
	if rec := upload("site", "acct-1"); rec.Code == http.StatusOK {
		t.Fatal("a posted voucher naming the account to an own-sector client was accepted")
	}
	if rec := upload("privasys-platform", "acct-1"); rec.Code != http.StatusOK {
		t.Fatalf("a posted shared-sector voucher: %d %s", rec.Code, rec.Body.String())
	}
	// The allocate step names the subject the wallet is to sign.
	for client, want := range map[string]string{"site": iss.SubjectFor("acct-1", "site"), "privasys-platform": "acct-1"} {
		rec := post(`{"client_id":"` + client + `"}`)
		var alloc struct{ SID, Subject string }
		_ = json.Unmarshal(rec.Body.Bytes(), &alloc)
		if rec.Code != http.StatusOK || alloc.Subject != want {
			t.Fatalf("allocate for %s: %d subject %q, want %q", client, rec.Code, alloc.Subject, want)
		}
	}
}

// A store with no client registry behind it names no subject and accepts no
// voucher: there is no account-id default to fall back to.
func TestNoRegistryNoVoucher(t *testing.T) {
	dir := t.TempDir()
	db, err := store.Open(filepath.Join(dir, "idp.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	iss, _ := tokens.NewIssuer(filepath.Join(dir, "k.pem"), "https://privasys.id")
	if _, err := db.Exec("INSERT INTO users (user_id) VALUES ('acct-1')"); err != nil {
		t.Fatal(err)
	}
	s, _ := New(db)
	s.SetWalletSessionResolver(func(token string) (string, bool) { return "acct-1", token == "tok" })
	req := httptest.NewRequest("POST", "/sessions/encauth", strings.NewReader(`{"client_id":"privasys-platform"}`))
	req.Header.Set("Authorization", "Bearer wallet:tok")
	rec := httptest.NewRecorder()
	s.HandlePostEncAuth(iss)(rec, req)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("allocate without a registry: %d %s", rec.Code, rec.Body.String())
	}
}
