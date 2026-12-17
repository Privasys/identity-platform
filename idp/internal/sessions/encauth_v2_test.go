// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package sessions

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Privasys/idp/internal/store"
	"github.com/Privasys/idp/internal/tokens"
	"github.com/fxamacker/cbor/v2"
)

type v2Rig struct {
	t     *testing.T
	s     *Store
	iss   *tokens.Issuer
	hw    *ecdsa.PrivateKey
	hwPub []byte
	sid   string
	encEC []byte
	encPQ []byte
	// voucherKey is the file of privasys.id's voucher key.
	voucherKey string
}

func newV2Rig(t *testing.T) *v2Rig {
	t.Helper()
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
	voucherKey := filepath.Join(dir, "voucher.pem")
	if _, err := iss.UseVoucherKey(voucherKey, false); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("INSERT INTO users (user_id) VALUES ('acct-1')"); err != nil {
		t.Fatal(err)
	}
	s, err := New(db)
	if err != nil {
		t.Fatal(err)
	}
	s.SetSectorResolver(func(string) string { return "" })
	s.SetAppsResolver(func(string) []string { return nil })
	hw, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	hwPub := elliptic.Marshal(elliptic.P256(), hw.PublicKey.X, hw.PublicKey.Y)
	s.SetPasskeysResolver(func(string) ([][]byte, error) { return [][]byte{hwPub}, nil })
	sess, err := s.FindOrCreateForApp("acct-1", "privasys-platform", "", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	pq := make([]byte, mldsa65PublicKeyLen)
	_, _ = rand.Read(pq)
	return &v2Rig{t: t, s: s, iss: iss, hw: hw, hwPub: hwPub, sid: sess.SID, encEC: sec1Pub(), encPQ: pq, voucherKey: voucherKey}
}

// voucher is a valid payload; change edits it before it is encoded.
func (r *v2Rig) voucher(change func(*VoucherV2)) []byte {
	r.t.Helper()
	now := uint64(time.Now().Unix())
	p := &VoucherV2{
		V: 2, Sub: "acct-1", SID: r.sid,
		WorkloadDigest: bytes32(1), EncMeas: bytes32(2), QuoteHash: bytes32(3),
		NotBefore: now - 10, NotAfter: now + 3600, WireMin: 3,
		EnclaveKeys: []VoucherKey{{Alg: AlgES256P256, Pub: r.encEC}, {Alg: AlgMLDSA65, Pub: r.encPQ}},
		HolderKeys:  []VoucherKey{{Alg: AlgES256P256, Pub: r.hwPub}},
	}
	if change != nil {
		change(p)
	}
	em, _ := cbor.CTAP2EncOptions().EncMode()
	b, err := em.Marshal(p)
	if err != nil {
		r.t.Fatal(err)
	}
	return b
}

func (r *v2Rig) sign(key *ecdsa.PrivateKey, msg []byte) []byte {
	d := sha256.Sum256(msg)
	x, y, _ := ecdsa.Sign(rand.Reader, key, d[:])
	sig := make([]byte, 64)
	x.FillBytes(sig[:32])
	y.FillBytes(sig[32:])
	return sig
}

// holderSig is the passkey's signature over the labelled payload.
func (r *v2Rig) holderSig(payload []byte) []VoucherSig {
	return []VoucherSig{{
		Alg: AlgES256P256, Kid: VoucherKeyID(r.hwPub),
		Sig: base64.RawURLEncoding.EncodeToString(r.sign(r.hw, labelled(VoucherV2HolderLabel, payload))),
	}}
}

func (r *v2Rig) put(payload []byte, sigs []VoucherSig) (*EnvelopeV2, error) {
	return r.s.PutEncAuthV2("acct-1", "", payload, sigs, "app.example", r.iss)
}

func TestAVoucherV2IsCountersignedOverItsHolderSignatures(t *testing.T) {
	r := newV2Rig(t)
	payload := r.voucher(nil)
	sigs := r.holderSig(payload)
	env, err := r.put(payload, sigs)
	if err != nil {
		t.Fatal(err)
	}
	if env.V != 2 || len(env.IdPSigs) != 1 || env.IdPSigs[0].Alg != AlgES256P256 || env.IdPSigs[0].Kid == "" {
		t.Fatalf("%+v", env)
	}

	// privasys.id's signature covers label || 0 || payload || holders, and
	// holders is over the raw holder signatures: another holder signature,
	// even a valid one, does not verify under it.
	data, err := os.ReadFile(r.voucherKey)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(data)
	priv, err := x509.ParseECPrivateKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	vk := &priv.PublicKey
	sec1 := elliptic.Marshal(elliptic.P256(), vk.X, vk.Y)
	if r.iss.PublicKey().Equal(vk) {
		t.Fatal("precondition: the voucher key is the token key")
	}
	// Signed by the voucher key, never the token key.
	tk := r.iss.PublicKey()
	idpSig0, _ := base64.RawURLEncoding.DecodeString(env.IdPSigs[0].Sig)
	raw0, _ := base64.RawURLEncoding.DecodeString(sigs[0].Sig)
	if VerifyES256Raw(elliptic.Marshal(elliptic.P256(), tk.X, tk.Y), idpSig0, labelled(VoucherV2IdPLabel, payload, holdersDigest([]string{AlgES256P256}, [][]byte{raw0}))) == nil {
		t.Fatal("countersigned with the token key")
	}
	idpSig, _ := base64.RawURLEncoding.DecodeString(env.IdPSigs[0].Sig)
	raw, _ := base64.RawURLEncoding.DecodeString(sigs[0].Sig)
	if err := VerifyES256Raw(sec1, idpSig, labelled(VoucherV2IdPLabel, payload, holdersDigest([]string{AlgES256P256}, [][]byte{raw}))); err != nil {
		t.Fatalf("the countersignature: %v", err)
	}
	other, _ := base64.RawURLEncoding.DecodeString(r.holderSig(payload)[0].Sig)
	if VerifyES256Raw(sec1, idpSig, labelled(VoucherV2IdPLabel, payload, holdersDigest([]string{AlgES256P256}, [][]byte{other}))) == nil {
		t.Fatal("the countersignature verifies over another holder signature")
	}
	if VerifyES256Raw(sec1, idpSig, append(payload, raw...)) == nil {
		t.Fatal("the countersignature verifies as a version 1 one")
	}

	// Stored beside version 1, and found by host.
	got, err := r.s.GetEncAuthV2(r.sid, "app.example")
	if err != nil || got.Payload != env.Payload {
		t.Fatalf("stored: %v %+v", err, got)
	}
	if _, err := r.s.GetEncAuth(r.sid, nil, "app.example"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a version 2 voucher is served as version 1: %v", err)
	}
	if _, err := r.s.GetEncAuthV2(r.sid, "other.example"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("another host: %v", err)
	}
	// A revoked session has none.
	if _, err := r.s.db.Exec(`UPDATE sessions SET revoked_at = CURRENT_TIMESTAMP WHERE sid = ?`, r.sid); err != nil {
		t.Fatal(err)
	}
	if _, err := r.s.GetEncAuthV2(r.sid, "app.example"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a revoked session's voucher: %v", err)
	}
}

func TestAVoucherV2IsRefusedUnlessEverythingHolds(t *testing.T) {
	r := newV2Rig(t)
	stranger, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	strangerPub := elliptic.Marshal(elliptic.P256(), stranger.PublicKey.X, stranger.PublicKey.Y)
	pq := make([]byte, mldsa65PublicKeyLen)

	for name, change := range map[string]func(*VoucherV2){
		"version 1":                func(p *VoucherV2) { p.V = 1 },
		"wire_min 2":               func(p *VoucherV2) { p.WireMin = 2 },
		"no wire_min":              func(p *VoucherV2) { p.WireMin = 0 },
		"a short hash":             func(p *VoucherV2) { p.QuoteHash = p.QuoteHash[:31] },
		"no ML-DSA enclave key":    func(p *VoucherV2) { p.EnclaveKeys = p.EnclaveKeys[:1] },
		"no ES256 enclave key":     func(p *VoucherV2) { p.EnclaveKeys = p.EnclaveKeys[1:] },
		"a short ML-DSA key":       func(p *VoucherV2) { p.EnclaveKeys[1].Pub = p.EnclaveKeys[1].Pub[:1951] },
		"an enclave key off curve": func(p *VoucherV2) { p.EnclaveKeys[0].Pub = append([]byte{4}, make([]byte, 64)...) },
		"keys out of order":        func(p *VoucherV2) { p.EnclaveKeys[0], p.EnclaveKeys[1] = p.EnclaveKeys[1], p.EnclaveKeys[0] },
		"a key twice":              func(p *VoucherV2) { p.EnclaveKeys[1] = p.EnclaveKeys[0] },
		"an unknown algorithm":     func(p *VoucherV2) { p.EnclaveKeys[1].Alg = "ML-DSA-66" },
		"five keys": func(p *VoucherV2) {
			p.EnclaveKeys = []VoucherKey{{Alg: "A"}, {Alg: "B"}, {Alg: "C"}, {Alg: "D"}, {Alg: "E"}}
		},
		"an ML-DSA holder key": func(p *VoucherV2) {
			p.HolderKeys = append(p.HolderKeys, VoucherKey{Alg: AlgMLDSA65, Pub: pq})
		},
		"no passkey":         func(p *VoucherV2) { p.HolderKeys = []VoucherKey{{Alg: AlgMLDSA65, Pub: pq}} },
		"a stranger's key":   func(p *VoucherV2) { p.HolderKeys[0].Pub = strangerPub },
		"expired":            func(p *VoucherV2) { p.NotAfter = p.NotBefore + 5 },
		"too long":           func(p *VoucherV2) { p.NotAfter = p.NotBefore + 101*24*3600 },
		"another session":    func(p *VoucherV2) { p.SID = "nope" },
		"another subject":    func(p *VoucherV2) { p.Sub = "acct-2" },
		"ends before begins": func(p *VoucherV2) { p.NotBefore, p.NotAfter = p.NotAfter, p.NotBefore },
	} {
		payload := r.voucher(change)
		if _, err := r.put(payload, r.holderSig(payload)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}

	payload := r.voucher(nil)
	good := r.holderSig(payload)
	for name, sigs := range map[string][]VoucherSig{
		"no signature":       nil,
		"two signatures":     append(good, good...),
		"another kid":        {{Alg: AlgES256P256, Kid: VoucherKeyID(strangerPub), Sig: good[0].Sig}},
		"another alg":        {{Alg: AlgMLDSA65, Kid: good[0].Kid, Sig: good[0].Sig}},
		"not base64url":      {{Alg: AlgES256P256, Kid: good[0].Kid, Sig: "!!"}},
		"unlabelled":         {{Alg: AlgES256P256, Kid: good[0].Kid, Sig: base64.RawURLEncoding.EncodeToString(r.sign(r.hw, payload))}},
		"the version 1 form": {{Alg: AlgES256P256, Kid: good[0].Kid, Sig: base64.RawURLEncoding.EncodeToString(r.sign(r.hw, labelled(VoucherV2IdPLabel, payload)))}},
		"by a stranger":      {{Alg: AlgES256P256, Kid: good[0].Kid, Sig: base64.RawURLEncoding.EncodeToString(r.sign(stranger, labelled(VoucherV2HolderLabel, payload)))}},
	} {
		if _, err := r.put(payload, sigs); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := r.put(payload, good); err != nil {
		t.Fatalf("the good one after all this: %v", err)
	}
}

func TestAVoucherV2MustBeCanonical(t *testing.T) {
	r := newV2Rig(t)
	good := r.voucher(nil)
	if _, err := DecodeVoucherV2(good); err != nil {
		t.Fatal(err)
	}
	// An unknown key (14), a repeated key, an indefinite-length map and a
	// non-shortest integer: each is refused, even where a lenient decoder
	// would read the same values.
	withExtra := func() []byte {
		var m map[int]any
		if err := cbor.Unmarshal(good, &m); err != nil {
			t.Fatal(err)
		}
		m[14] = 1
		em, _ := cbor.CTAP2EncOptions().EncMode()
		b, _ := em.Marshal(m)
		return b
	}()
	repeated := append([]byte{good[0] + 1}, good[1:]...)
	repeated = append(repeated, 0x01, 0x02) // key 1 again, value 2
	indefinite := append(append([]byte{0xbf}, good[1:]...), 0xff)
	// Key 1 (v) is the first entry: 0x01 0x02. Write the value 2 as 0x18 0x02.
	long := append([]byte{good[0], 0x01, 0x18, 0x02}, good[3:]...)
	for name, b := range map[string][]byte{"an unknown key": withExtra, "a repeated key": repeated, "indefinite length": indefinite, "a long integer": long, "a trailing byte": append(append([]byte{}, good...), 0)} {
		if _, err := DecodeVoucherV2(b); err == nil {
			t.Errorf("%s: decoded", name)
		}
	}
	if !strings.HasPrefix(string([]byte{good[1], good[2]}), "\x01\x02") {
		t.Fatalf("the first entry is not v=2: % x", good[:3])
	}
}

// Without a voucher key privasys.id makes no voucher v2: the token key never
// countersigns one.
func TestNoVoucherV2WithoutTheVoucherKey(t *testing.T) {
	r := newV2Rig(t)
	iss, err := tokens.NewIssuer(filepath.Join(t.TempDir(), "k.pem"), "https://privasys.id")
	if err != nil {
		t.Fatal(err)
	}
	r.iss = iss
	payload := r.voucher(nil)
	if _, err := r.put(payload, r.holderSig(payload)); !errors.Is(err, tokens.ErrNoVoucherKey) {
		t.Fatalf("without a voucher key: %v", err)
	}
	if _, err := r.s.GetEncAuthV2(r.sid, "app.example"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("stored anyway: %v", err)
	}
}

// The frame's X-Wing key is bound by its hash in the statement as a P-256 key
// is; an enclave of wire v3 checks the hash against the 1,216 bytes it got.
func TestTheStatementBindsAnXWingKey(t *testing.T) {
	r := newV2Rig(t)
	sdkPub := make([]byte, XWingPublicKeyLen)
	_, _ = rand.Read(sdkPub)
	payload := r.voucher(nil)
	bind, err := r.iss.IssueEncAuthBind(r.sid, payload, sdkPub, "client", "")
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(bind, ".")
	claims, _ := base64.RawURLEncoding.DecodeString(parts[1])
	sum := sha256.Sum256(sdkPub)
	if !strings.Contains(string(claims), base64.RawURLEncoding.EncodeToString(sum[:])) {
		t.Fatalf("spk is not the key's hash: %s", claims)
	}
}
