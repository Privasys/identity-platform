// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package wia

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
)

// ── a test certificate authority standing in for Google's and Apple's ─────

type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

var serials int64 = 100

func newCA(t *testing.T, name string) *testCA {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	serials++
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(serials),
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	return &testCA{cert: cert, key: key}
}

func (ca *testCA) issue(t *testing.T, pub *ecdsa.PublicKey, ext []pkix.Extension, isCA bool) *x509.Certificate {
	t.Helper()
	serials++
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(serials),
		Subject:               pkix.Name{CommonName: "test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		ExtraExtensions:       ext,
		IsCA:                  isCA,
		BasicConstraintsValid: isCA,
	}
	if isCA {
		tmpl.KeyUsage = x509.KeyUsageCertSign
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, pub, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c
}

func (ca *testCA) pool() *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(ca.cert)
	return p
}

func (ca *testCA) pem() string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.cert.Raw}))
}

type fakeRevocations struct {
	revoked map[string]bool
	err     error
}

func (f *fakeRevocations) Revoked(serial string) (bool, error) {
	if f.err != nil {
		return false, f.err
	}
	return f.revoked[serial], nil
}

// ── Android ───────────────────────────────────────────────────────────────

type androidCase struct {
	level, kmLevel int
	locked         bool
	bootState      int
	noRootOfTrust  bool
	pkg            string
	digest         []byte
	noAppID        bool
}

func goodAndroid() androidCase {
	return androidCase{level: androidSecurityTEE, kmLevel: androidSecurityTEE, locked: true, bootState: androidBootVerified,
		pkg: WalletPackage, digest: WalletSigningDigest}
}

func explicit(tag int, inner []byte) []byte {
	b, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: tag, IsCompound: true, Bytes: inner})
	if err != nil {
		panic(err)
	}
	return b
}

func seq(parts ...[]byte) asn1.RawValue {
	var body []byte
	for _, p := range parts {
		body = append(body, p...)
	}
	b, _ := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: body})
	return asn1.RawValue{FullBytes: b}
}

func (c androidCase) keyDescription(t *testing.T, challenge []byte) []byte {
	t.Helper()
	var hw [][]byte
	if !c.noRootOfTrust {
		rot, err := asn1.Marshal(rootOfTrust{VerifiedBootKey: make([]byte, 32), DeviceLocked: c.locked, VerifiedBootState: asn1.Enumerated(c.bootState)})
		if err != nil {
			t.Fatal(err)
		}
		hw = append(hw, explicit(androidTagRootTrust, rot))
	}
	var sw [][]byte
	if !c.noAppID {
		id, err := asn1.Marshal(attestationAppID{Packages: []attestationPackage{{Name: []byte(c.pkg), Version: 1}}, Digests: [][]byte{c.digest}})
		if err != nil {
			t.Fatal(err)
		}
		octets, _ := asn1.Marshal(id)
		sw = append(sw, explicit(androidTagAppID, octets))
	}
	kd, err := asn1.Marshal(keyDescription{
		AttestationVersion: 200, AttestationSecurityLevel: asn1.Enumerated(c.level),
		KeymasterVersion: 200, KeymasterSecurityLevel: asn1.Enumerated(c.kmLevel),
		AttestationChallenge: challenge, UniqueID: []byte{},
		SoftwareEnforced: seq(sw...), TeeEnforced: seq(hw...),
	})
	if err != nil {
		t.Fatal(err)
	}
	return kd
}

// androidChain is leaf (holder key) ← intermediate ← root, base64 DER.
func androidChain(t *testing.T, root *testCA, holder *ecdsa.PrivateKey, kd []byte) ([]string, []*x509.Certificate) {
	t.Helper()
	interKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	inter := root.issue(t, &interKey.PublicKey, nil, true)
	interCA := &testCA{cert: inter, key: interKey}
	leaf := interCA.issue(t, &holder.PublicKey, []pkix.Extension{{Id: oidAndroidKeyAttestation, Value: kd}}, false)
	return []string{base64.StdEncoding.EncodeToString(leaf.Raw), base64.StdEncoding.EncodeToString(inter.Raw)},
		[]*x509.Certificate{leaf, inter}
}

func TestStrictAndroid(t *testing.T) {
	root := newCA(t, "test Google root")
	challenge := []byte("enrolment-challenge")
	holder, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	policy := func() AttestPolicy {
		return AttestPolicy{Mode: "strict", AndroidRoots: root.pool(), AndroidAllowTEE: true,
			Revoked: &fakeRevocations{revoked: map[string]bool{}}}
	}
	check := func(c androidCase, p AttestPolicy) (string, error) {
		chain, _ := androidChain(t, root, holder, c.keyDescription(t, challenge))
		return validateDevice("android", Attestation{ChainB64: chain}, challenge, nil, &holder.PublicKey, p)
	}

	if level, err := check(goodAndroid(), policy()); err != nil || level != "tee" {
		t.Fatalf("a genuine chain: level %q, err %v", level, err)
	}
	sb := goodAndroid()
	sb.level, sb.kmLevel = androidSecurityStrongBox, androidSecurityStrongBox
	if level, err := check(sb, policy()); err != nil || level != "strongbox" {
		t.Fatalf("a StrongBox chain: level %q, err %v", level, err)
	}

	cases := map[string]struct {
		change func(*androidCase, *AttestPolicy)
		code   string
	}{
		"another root":                    {func(_ *androidCase, p *AttestPolicy) { p.AndroidRoots = newCA(t, "other").pool() }, "android-chain-root"},
		"Google's real roots":             {func(_ *androidCase, p *AttestPolicy) { p.AndroidRoots = nil }, "android-chain-root"},
		"no status list":                  {func(_ *androidCase, p *AttestPolicy) { p.Revoked = nil }, "android-revocation-unknown"},
		"a stale status list":             {func(_ *androidCase, p *AttestPolicy) { p.Revoked = &fakeRevocations{err: errors.New("stale")} }, "android-revocation-unknown"},
		"software keymint":                {func(c *androidCase, _ *AttestPolicy) { c.kmLevel = androidSecuritySoftware }, "android-not-hardware"},
		"software attestation":            {func(c *androidCase, _ *AttestPolicy) { c.level = androidSecuritySoftware }, "android-not-hardware"},
		"an unlocked device":              {func(c *androidCase, _ *AttestPolicy) { c.locked = false }, "android-device-unlocked"},
		"unverified software":             {func(c *androidCase, _ *AttestPolicy) { c.bootState = 2 }, "android-device-unlocked"},
		"no root of trust":                {func(c *androidCase, _ *AttestPolicy) { c.noRootOfTrust = true }, "android-root-of-trust"},
		"no application id":               {func(c *androidCase, _ *AttestPolicy) { c.noAppID = true }, "android-app-id"},
		"another app":                     {func(c *androidCase, _ *AttestPolicy) { c.pkg = "com.example.other" }, "android-other-app"},
		"another signer":                  {func(c *androidCase, _ *AttestPolicy) { c.digest = make([]byte, 32) }, "android-other-signer"},
		"TEE where StrongBox is required": {func(_ *androidCase, p *AttestPolicy) { p.AndroidAllowTEE = false }, "android-not-strongbox"},
	}
	for name, tc := range cases {
		c, p := goodAndroid(), policy()
		tc.change(&c, &p)
		_, err := check(c, p)
		if got := ReasonOf(err); got != tc.code {
			t.Errorf("%s: reason %q (%v), want %q", name, got, err, tc.code)
		}
	}

	// A revoked intermediate.
	chain, certs := androidChain(t, root, holder, goodAndroid().keyDescription(t, challenge))
	p := policy()
	p.Revoked = &fakeRevocations{revoked: map[string]bool{certs[1].SerialNumber.Text(16): true}}
	if _, err := validateDevice("android", Attestation{ChainB64: chain}, challenge, nil, &holder.PublicKey, p); ReasonOf(err) != "android-revoked" {
		t.Errorf("a revoked intermediate: %v", err)
	}
	// The leaf alone, with no issuer.
	if _, err := validateDevice("android", Attestation{ChainB64: chain[:1]}, challenge, nil, &holder.PublicKey, policy()); ReasonOf(err) != "android-chain-shape" {
		t.Errorf("a leaf alone: %v", err)
	}
	// Soft accepts the same leaf alone, as unverified.
	soft := policy()
	soft.Mode = "soft"
	if level, err := ValidateDevice("android", Attestation{ChainB64: chain[:1]}, challenge, nil, &holder.PublicKey, soft); err != nil || level != LevelUnverified {
		t.Errorf("soft: level %q, err %v", level, err)
	}
}

// ── iOS ───────────────────────────────────────────────────────────────────

type iosCase struct {
	team, bundle string
	counter      uint32
	aaguid       []byte
	badCredID    bool
	badKeyID     bool
}

func goodIOS() iosCase {
	return iosCase{team: "TEAM123456", bundle: "org.privasys.wallet", aaguid: appAttestAAGUID}
}

func (c iosCase) build(t *testing.T, root *testCA, challenge, holderRaw []byte) Attestation {
	t.Helper()
	att, _ := c.buildWithKey(t, root, challenge, holderRaw)
	return att
}

// buildWithKey also returns the App Attest private key, to make assertions.
func (c iosCase) buildWithKey(t *testing.T, root *testCA, challenge, holderRaw []byte) (Attestation, *ecdsa.PrivateKey) {
	t.Helper()
	credKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	point, _ := credKey.PublicKey.ECDH()
	keyHash := sha256.Sum256(point.Bytes())
	credID := keyHash[:]
	if c.badCredID {
		credID = make([]byte, 32)
	}
	rp := sha256.Sum256([]byte(c.team + "." + c.bundle))
	ad := append([]byte{}, rp[:]...)
	ad = append(ad, 0x41)
	ad = binary.BigEndian.AppendUint32(ad, c.counter)
	ad = append(ad, c.aaguid...)
	ad = binary.BigEndian.AppendUint16(ad, uint16(len(credID)))
	ad = append(ad, credID...)
	ad = append(ad, 0xa0) // a COSE key would follow; not read

	cdh := sha256.Sum256(append(append([]byte{}, challenge...), holderRaw...))
	nonce := sha256.Sum256(append(append([]byte{}, ad...), cdh[:]...))
	ext, _ := asn1.Marshal(struct {
		Nonce []byte `asn1:"tag:1,explicit"`
	}{nonce[:]})
	interKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	inter := root.issue(t, &interKey.PublicKey, nil, true)
	cred := (&testCA{cert: inter, key: interKey}).issue(t, &credKey.PublicKey, []pkix.Extension{{Id: oidAppleAppAttestNonce, Value: ext}}, false)

	var obj appAttestObject
	obj.Fmt = "apple-appattest"
	obj.AttStmt.X5c = [][]byte{cred.Raw, inter.Raw}
	obj.AuthData = ad
	enc, err := cbor.Marshal(&obj)
	if err != nil {
		t.Fatal(err)
	}
	keyID := base64.StdEncoding.EncodeToString(keyHash[:])
	if c.badKeyID {
		keyID = base64.StdEncoding.EncodeToString(make([]byte, 32))
	}
	return Attestation{KeyID: keyID, AttObjectB64: base64.StdEncoding.EncodeToString(enc)}, credKey
}

func TestStrictAppAttest(t *testing.T) {
	root := newCA(t, "test Apple root")
	challenge := []byte("enrolment-challenge")
	holder, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	holderRaw := elliptic.Marshal(elliptic.P256(), holder.X, holder.Y)
	policy := func() AttestPolicy {
		return AttestPolicy{Mode: "strict", AppleRootPEM: root.pem(), AppleTeamID: "TEAM123456", AppleBundleID: "org.privasys.wallet"}
	}
	check := func(c iosCase, p AttestPolicy) error {
		_, err := validateDevice("ios", c.build(t, root, challenge, holderRaw), challenge, holderRaw, &holder.PublicKey, p)
		return err
	}
	if err := check(goodIOS(), policy()); err != nil {
		t.Fatalf("a genuine attestation: %v", err)
	}

	cases := map[string]struct {
		change func(*iosCase, *AttestPolicy)
		code   string
	}{
		"another root":          {func(_ *iosCase, p *AttestPolicy) { p.AppleRootPEM = newCA(t, "other").pem() }, "ios-chain-root"},
		"no root configured":    {func(_ *iosCase, p *AttestPolicy) { p.AppleRootPEM = "" }, "ios-root-missing"},
		"no app id configured":  {func(_ *iosCase, p *AttestPolicy) { p.AppleBundleID = "" }, "ios-app-id-missing"},
		"another app":           {func(c *iosCase, _ *AttestPolicy) { c.bundle = "com.example.other" }, "ios-other-app"},
		"a development build":   {func(c *iosCase, _ *AttestPolicy) { c.aaguid = []byte("appattestdevelop") }, "ios-aaguid"},
		"a used key":            {func(c *iosCase, _ *AttestPolicy) { c.counter = 1 }, "ios-counter"},
		"a wrong credential id": {func(c *iosCase, _ *AttestPolicy) { c.badCredID = true }, "ios-credential-id"},
		"a wrong key id":        {func(c *iosCase, _ *AttestPolicy) { c.badKeyID = true }, "ios-key-id"},
	}
	for name, tc := range cases {
		c, p := goodIOS(), policy()
		tc.change(&c, &p)
		if got := ReasonOf(check(c, p)); got != tc.code {
			t.Errorf("%s: reason %q, want %q", name, got, tc.code)
		}
	}
	// Bytes that are not an attestation object.
	_, err := validateDevice("ios", Attestation{AttObjectB64: "AQID"}, challenge, holderRaw, &holder.PublicKey, policy())
	if ReasonOf(err) != "ios-not-attestation-object" {
		t.Errorf("an assertion: %v", err)
	}
}

// ── the shadow verdicts ───────────────────────────────────────────────────

func TestSoftEnrolmentCountsItsStrictVerdict(t *testing.T) {
	h, _ := newTestHandler(t, "soft")
	h.shadow = NewShadow()
	holder, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	challenge := getChallenge(t, h)
	hpB64, _ := holderPubB64(holder)
	w := post(h.HandleEnrol, "/wia/enrol", "good", enrolRequest{
		Platform: "android", HolderPub: hpB64, Challenge: challengeB64,
		HolderSig:     popSig(t, holder, challenge),
		Attestation:   Attestation{IntegrityToken: "anything"},
		WalletVersion: "1.5.24",
	})
	if w.Code != 200 {
		t.Fatalf("enrol: %d %s", w.Code, w.Body.String())
	}
	want := shadowKey{platform: "android", version: "1.5.24", verdict: "android-play-integrity"}
	if h.shadow.counts[want] != 1 {
		t.Fatalf("counts = %v, want one %v", h.shadow.counts, want)
	}
}

func TestShadowLabelsCarryNothingElse(t *testing.T) {
	for in, want := range map[string]string{
		"":                           "none",
		"1.5.24":                     "1.5.24",
		"1.5.24+build-7":             "1.5.24+build-7",
		"1.5 24":                     "other",
		"someone@example.com":        "other",
		strings.Repeat("1", 25):      "other",
		"1.5.24\nwia shadow: forged": "other",
	} {
		if got := safeLabel(in, 24); got != want {
			t.Errorf("safeLabel(%q) = %q, want %q", in, got, want)
		}
	}
}

// ── the roots are the attribute verifier's ────────────────────────────────

// The SHA-256 of each root certificate (DER, so line endings do not matter).
// The same values are to be pinned in container-app-attribute-verifier's
// keyattest tests: a root changed on one side only fails one of them.
func TestGoogleRootsArePinned(t *testing.T) {
	for name, pair := range map[string]struct {
		file []byte
		want string
	}{
		"google-root-rsa-2022.crt": {googleRootRSA, "cedb1cb6dc896ae5ec797348bce9286753c2b38ee71ce0fbe34a9a1248800dfc"},
		"google-root-ec-2025.crt":  {googleRootEC, "6d9db4ce6c5c0b293166d08986e05774a8776ceb525d9e4329520de12ba4bcc0"},
	} {
		block, rest := pem.Decode(pair.file)
		if block == nil || len(strings.TrimSpace(string(rest))) != 0 {
			t.Fatalf("%s is not one PEM certificate", name)
		}
		sum := sha256.Sum256(block.Bytes)
		if hex.EncodeToString(sum[:]) != pair.want {
			t.Errorf("%s changed: SHA-256 %x", name, sum)
		}
	}
	if hex.EncodeToString(WalletSigningDigest) != strings.ToLower("5EE508E504E1F256C521BEB8E4170D1A13CC9A3311DF256072D33AE5EACD9F64") {
		t.Error("the wallet signing digest changed")
	}
	GoogleRoots() // panics if they do not parse
}
