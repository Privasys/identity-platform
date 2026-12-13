// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package wia

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/Privasys/idp/internal/store"
	"github.com/Privasys/idp/internal/tokens"
)

type renewalRig struct {
	t       *testing.T
	h       *Handler
	db      *store.DB
	root    *testCA
	revoked *fakeRevocations
	holder  *ecdsa.PrivateKey
}

func newRenewalRig(t *testing.T, mode string) *renewalRig {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "idp.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	keys, err := NewAttestedKeys(db.DB)
	if err != nil {
		t.Fatal(err)
	}
	iss, err := tokens.NewIssuer(filepath.Join(t.TempDir(), "wia-key.pem"), "https://privasys.id/wallet-provider")
	if err != nil {
		t.Fatal(err)
	}
	root := newCA(t, "test Google root")
	revoked := &fakeRevocations{revoked: map[string]bool{}}
	users := map[string]string{"good": "user-1", "other": "user-2"}
	h := New(Config{
		Issuer: iss,
		Resolver: func(tok string) (string, bool) {
			u, ok := users[tok]
			return u, ok
		},
		Policy:       AttestPolicy{Mode: mode, AndroidRoots: root.pool(), AndroidAllowTEE: true, Revoked: revoked},
		TTL:          48 * time.Hour,
		Shadow:       NewShadow(),
		AttestedKeys: keys,
	})
	holder, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	return &renewalRig{t: t, h: h, db: db, root: root, revoked: revoked, holder: holder}
}

// enrol asks for a challenge as bearer and enrols the rig's holder key with
// chain, or with a chain made for the new challenge when fresh is true.
func (r *renewalRig) enrol(bearer string, fresh bool, chain []string) (int, string, []string) {
	r.t.Helper()
	w := post(r.h.HandleChallenge, "/wia/challenge", bearer, nil)
	if w.Code != 200 {
		return w.Code, "", nil
	}
	var out struct {
		Challenge string `json:"challenge"`
	}
	json.Unmarshal(w.Body.Bytes(), &out)
	challenge := decodeChallenge(r.t, out.Challenge)
	if fresh {
		chain, _ = androidChain(r.t, r.root, r.holder, goodAndroid().keyDescription(r.t, challenge))
	}
	hp, _ := holderPubB64(r.holder)
	w = post(r.h.HandleEnrol, "/wia/enrol", bearer, enrolRequest{
		Platform: "android", HolderPub: hp, Challenge: out.Challenge,
		HolderSig: popSig(r.t, r.holder, challenge), Attestation: Attestation{ChainB64: chain},
		WalletVersion: "1.5.33",
	})
	var res enrolResponse
	json.Unmarshal(w.Body.Bytes(), &res)
	return w.Code, res.Level, chain
}

func decodeChallenge(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func (r *renewalRig) recorded(user string) bool {
	r.t.Helper()
	spki, _ := SPKIHash(&r.holder.PublicKey)
	rec, err := r.h.keys.Get(user, spki)
	if err != nil {
		r.t.Fatal(err)
	}
	return rec != nil
}

func TestAnAttestedAndroidKeyRenewsFromItsRecord(t *testing.T) {
	r := newRenewalRig(t, "strict")
	code, level, chain := r.enrol("good", true, nil)
	if code != 200 || level != "tee" || !r.recorded("user-1") {
		t.Fatalf("first enrolment: %d %q recorded=%v", code, level, r.recorded("user-1"))
	}
	// Renewal with no chain, then with the same chain: the record is checked
	// again against the challenge it was made for.
	if code, level, _ := r.enrol("good", false, nil); code != 200 || level != "tee" {
		t.Fatalf("renewal without a chain: %d %q", code, level)
	}
	if code, _, _ := r.enrol("good", false, chain); code != 200 {
		t.Fatalf("renewal with the same chain: %d", code)
	}
	// The record is checked in full each time: a revoked intermediate ends it.
	_, certs := decodeChain(t, chain)
	r.revoked.revoked[certs[1].SerialNumber.Text(16)] = true
	if code, _, _ := r.enrol("good", false, nil); code != http.StatusForbidden {
		t.Fatalf("renewal after a revocation: %d", code)
	}
}

func TestAChainForAnOldChallengeIsNoRenewal(t *testing.T) {
	r := newRenewalRig(t, "strict")
	_, _, chain := r.enrol("good", true, nil)
	// Another wallet identity holds no record of the key: the old chain is a
	// new attestation, against a challenge it was not made for.
	if code, _, _ := r.enrol("other", false, chain); code != http.StatusForbidden {
		t.Fatalf("an old chain under another identity: %d", code)
	}
	if code, _, _ := r.enrol("other", false, nil); code != http.StatusForbidden {
		t.Fatalf("no chain under another identity: %d", code)
	}
	if r.recorded("user-2") {
		t.Fatal("a refused enrolment was recorded")
	}
}

func TestSoftModeRecordsWhatStrictWouldAccept(t *testing.T) {
	r := newRenewalRig(t, "soft")
	if code, level, _ := r.enrol("good", true, nil); code != 200 || level != LevelUnverified || !r.recorded("user-1") {
		t.Fatalf("soft enrolment: %d %q recorded=%v", code, level, r.recorded("user-1"))
	}
	if code, level, _ := r.enrol("good", false, nil); code != 200 || level != LevelUnverified {
		t.Fatalf("soft renewal: %d %q", code, level)
	}
	ok := shadowKey{platform: "android", version: "1.5.33", verdict: "ok"}
	if r.h.shadow.counts[ok] != 2 {
		t.Fatalf("shadow counts = %v, want two ok", r.h.shadow.counts)
	}
	// A key strict would refuse is not recorded.
	r2 := newRenewalRig(t, "soft")
	r2.h.policy.AndroidRoots = newCA(t, "other").pool()
	if code, _, _ := r2.enrol("good", true, nil); code != 200 || r2.recorded("user-1") {
		t.Fatalf("a key strict refuses: %d recorded=%v", code, r2.recorded("user-1"))
	}
}

func TestAccountDeletionRemovesTheRecord(t *testing.T) {
	r := newRenewalRig(t, "strict")
	r.enrol("good", true, nil)
	if !r.recorded("user-1") {
		t.Fatal("not recorded")
	}
	if _, err := r.db.Exec(`INSERT INTO users (user_id) VALUES ('user-1')`); err != nil {
		t.Fatal(err)
	}
	if err := r.db.DeleteUserData("user-1"); err != nil {
		t.Fatal(err)
	}
	if r.recorded("user-1") {
		t.Fatal("the record outlived the account")
	}
}

func decodeChain(t *testing.T, chain []string) ([][]byte, []*x509.Certificate) {
	t.Helper()
	var ders [][]byte
	var certs []*x509.Certificate
	for _, c := range chain {
		der, err := base64.StdEncoding.DecodeString(c)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		ders, certs = append(ders, der), append(certs, cert)
	}
	return ders, certs
}

func TestAnOldRecordNeedsAFreshAttestation(t *testing.T) {
	r := newRenewalRig(t, "strict")
	_, _, chain := r.enrol("good", true, nil)
	spki, _ := SPKIHash(&r.holder.PublicKey)
	old := time.Now().Add(-MaxAttestedAge - time.Hour).Unix()
	if _, err := r.db.Exec(`UPDATE wia_attested_keys SET created_at = ? WHERE spki_sha256 = ?`, old, spki); err != nil {
		t.Fatal(err)
	}
	code, reason := r.enrolReason("good", chain)
	if code != http.StatusForbidden || reason != "android-challenge" {
		t.Fatalf("an old record: %d %q, want 403 android-challenge", code, reason)
	}
	// A new attestation, against a new challenge, records the key again.
	if code, _, _ := r.enrol("good", true, nil); code != 200 {
		t.Fatalf("a fresh attestation: %d", code)
	}
	if code, _, _ := r.enrol("good", false, nil); code != 200 {
		t.Fatalf("renewal after it: %d", code)
	}
}

func TestARefusalCarriesItsReasonCode(t *testing.T) {
	r := newRenewalRig(t, "strict")
	_, _, chain := r.enrol("good", true, nil)
	if code, reason := r.enrolReason("other", chain); code != http.StatusForbidden || reason != "android-challenge" {
		t.Fatalf("a chain with no record: %d %q", code, reason)
	}
	if code, reason := r.enrolReason("other", nil); code != http.StatusForbidden || reason != "android-no-evidence" {
		t.Fatalf("no chain and no record: %d %q", code, reason)
	}
}

// enrolReason enrols the rig's key with chain as is and returns the status and
// the refusal's reason code.
func (r *renewalRig) enrolReason(bearer string, chain []string) (int, string) {
	r.t.Helper()
	w := post(r.h.HandleChallenge, "/wia/challenge", bearer, nil)
	var out struct {
		Challenge string `json:"challenge"`
	}
	json.Unmarshal(w.Body.Bytes(), &out)
	challenge := decodeChallenge(r.t, out.Challenge)
	hp, _ := holderPubB64(r.holder)
	w = post(r.h.HandleEnrol, "/wia/enrol", bearer, enrolRequest{
		Platform: "android", HolderPub: hp, Challenge: out.Challenge,
		HolderSig: popSig(r.t, r.holder, challenge), Attestation: Attestation{ChainB64: chain},
	})
	var res struct {
		Reason string `json:"reason"`
	}
	json.Unmarshal(w.Body.Bytes(), &res)
	return w.Code, res.Reason
}
