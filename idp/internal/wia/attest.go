// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

// Package wia implements the IdP (wallet-provider) half of Wallet Instance
// Attestation: it proves the wallet's hardware holder key lives in genuine
// hardware inside our genuine app, then issues a short-lived WIA JWT with
// cnf.jwk = holder_pub that the verifier enclave requires before doing any
// (free) identity verification. See attribute-billing-plan §3.
package wia

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	_ "embed"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/fxamacker/cbor/v2"
)

// LevelUnverified is the level of every WIA issued in soft mode, whatever the
// device sent: soft verifies no device evidence, so it never names a platform
// level a verifier could mistake for a checked one.
const LevelUnverified = "unverified"

// Android Keystore key-attestation extension (KeyDescription).
var oidAndroidKeyAttestation = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 1, 17}

// Apple App Attest nonce extension (SHA-256 of authData ‖ clientDataHash).
var oidAppleAppAttestNonce = asn1.ObjectIdentifier{1, 2, 840, 113635, 100, 8, 2}

// Android attestation security levels (KeyDescription.attestationSecurityLevel).
const (
	androidSecuritySoftware  = 0
	androidSecurityTEE       = 1
	androidSecurityStrongBox = 2
)

// KeyMint authorization tags and values read in strict mode.
const (
	androidBootVerified = 0
	androidTagRootTrust = 704
	androidTagAppID     = 709
)

// Google's hardware attestation roots and the wallet's Android identity. They
// are the same files and values as the attribute verifier's keyattest package
// (container-app-attribute-verifier); both pin the files' SHA-256 in a test, so
// the two cannot drift apart unnoticed.
var (
	//go:embed google-root-rsa-2022.crt
	googleRootRSA []byte
	//go:embed google-root-ec-2025.crt
	googleRootEC []byte
)

// WalletPackage is the wallet's Android package name.
const WalletPackage = "org.privasys.wallet"

// WalletSigningDigest is the SHA-256 of the wallet's Play app signing
// certificate, as privasys.id publishes it in assetlinks.json.
var WalletSigningDigest = mustHex("5EE508E504E1F256C521BEB8E4170D1A13CC9A3311DF256072D33AE5EACD9F64")

// appAttestAAGUID is the App Attest environment of a production build:
// "appattest" followed by seven zero bytes ("appattestdevelop" is a
// development build).
var appAttestAAGUID = append([]byte("appattest"), make([]byte, 7)...)

// Revocations says whether a certificate serial (lowercase hex) is revoked in
// Google's attestation status list. It errs when it cannot answer, for
// instance when its copy of the list is too old: the check then fails.
type Revocations interface {
	Revoked(serialHex string) (bool, error)
}

// AttestPolicy governs how strictly device attestation is checked. Every mode
// but "soft", the empty one included, is strict, so a missing or mistyped
// setting fails closed. Strict mode refuses a device when the material it needs
// is missing; it never silently downgrades. "soft" checks structure and the
// holder-key binding only, must be set by name, and issues level "unverified".
type AttestPolicy struct {
	Mode string // "soft", or anything else for strict
	// StrictPlatforms are checked strictly even in soft mode ("ios",
	// "android"): a platform is switched on once its shadow log is clean.
	StrictPlatforms []string

	// Apple (iOS App Attest)
	AppleTeamID   string
	AppleBundleID string
	AppleRootPEM  string // Apple App Attestation Root CA (required for strict iOS)

	// Android (hardware Keystore key attestation). The roots, package and
	// signer default to Google's roots and the wallet's identity above; the
	// fields exist for tests.
	AndroidRoots    *x509.CertPool
	AndroidPackage  string
	AndroidSigners  [][]byte
	AndroidAllowTEE bool        // when false, require StrongBox (reject plain TEE)
	Revoked         Revocations // Google's status list (required for strict Android)

	Now func() time.Time
}

func (p AttestPolicy) strict() bool { return p.Mode != "soft" }

// Strict reports whether the policy checks device attestation strictly.
func (p AttestPolicy) Strict() bool { return p.strict() }

// StrictFor reports whether devices of platform are checked strictly: always
// in strict mode, and in soft mode for the platforms named in StrictPlatforms.
func (p AttestPolicy) StrictFor(platform string) bool {
	return p.strict() || slices.Contains(p.StrictPlatforms, platform)
}

// asStrict is the same policy in strict mode, for the shadow verdict.
func (p AttestPolicy) asStrict() AttestPolicy {
	p.Mode = "strict"
	return p
}

// MissingForStrict names, by field, what strict mode needs and does not have,
// for a startup log. Strict refuses the devices whose material is missing.
func (p AttestPolicy) MissingForStrict() []string {
	var missing []string
	for _, m := range []struct {
		name string
		set  bool
	}{
		{"AppleRootPEM", p.AppleRootPEM != ""},
		{"AppleTeamID", p.AppleTeamID != ""},
		{"AppleBundleID", p.AppleBundleID != ""},
		{"Revoked", p.Revoked != nil},
	} {
		if !m.set {
			missing = append(missing, m.name)
		}
	}
	return missing
}

func (p AttestPolicy) now() time.Time {
	if p.Now != nil {
		return p.Now()
	}
	return time.Now()
}

func (p AttestPolicy) androidRoots() *x509.CertPool {
	if p.AndroidRoots != nil {
		return p.AndroidRoots
	}
	return GoogleRoots()
}

func (p AttestPolicy) androidPackage() string {
	if p.AndroidPackage != "" {
		return p.AndroidPackage
	}
	return WalletPackage
}

func (p AttestPolicy) androidSigners() [][]byte {
	if len(p.AndroidSigners) > 0 {
		return p.AndroidSigners
	}
	return [][]byte{WalletSigningDigest}
}

// GoogleRoots returns a pool holding Google's attestation roots.
func GoogleRoots() *x509.CertPool {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(googleRootRSA) || !pool.AppendCertsFromPEM(googleRootEC) {
		panic("wia: embedded Google roots do not parse")
	}
	return pool
}

// refusal is a refused device with a fixed reason code: the code is what the
// shadow log counts, so the log holds no certificate or key material.
type refusal struct {
	code string
	msg  string
}

func (r *refusal) Error() string { return r.msg }

func refuse(code, format string, args ...any) error {
	return &refusal{code: code, msg: fmt.Sprintf(format, args...)}
}

// ReasonOf is the fixed reason code of a refusal, "ok" for none, and "other"
// for an error that carries no code.
func ReasonOf(err error) string {
	if err == nil {
		return "ok"
	}
	var r *refusal
	if errors.As(err, &r) {
		return r.code
	}
	return "other"
}

// Attestation is the platform device-integrity evidence a wallet submits at
// enrolment. Exactly one platform's fields are populated.
type Attestation struct {
	// iOS App Attest
	KeyID        string `json:"key_id,omitempty"`
	AttObjectB64 string `json:"attestation,omitempty"` // base64 CBOR apple-appattest object

	// Android hardware Keystore key attestation (leaf-first DER cert chain).
	ChainB64 []string `json:"chain,omitempty"`

	// Android Play Integrity token (fallback — not the preferred path).
	IntegrityToken string `json:"integrity_token,omitempty"`
}

// verifyHolderPoP checks a proof-of-possession: an ECDSA (ASN.1 DER) signature
// by the holder key over the enrolment challenge. NativeKeys.sign hashes the
// message with SHA-256 on both platforms, so we verify over SHA-256(challenge).
func verifyHolderPoP(holderPub *ecdsa.PublicKey, challenge, derSig []byte) error {
	digest := sha256.Sum256(challenge)
	if !ecdsa.VerifyASN1(holderPub, digest[:], derSig) {
		return errors.New("holder proof-of-possession signature is invalid")
	}
	return nil
}

// ValidateDevice checks that the platform attestation binds this holder key on
// genuine hardware/app and returns the attested security level; in soft mode
// the level is always LevelUnverified. It does NOT check the holder PoP (the
// handler does that separately). challenge and holderPubRaw are raw bytes;
// holderPub is the parsed key.
func ValidateDevice(platform string, att Attestation, challenge, holderPubRaw []byte, holderPub *ecdsa.PublicKey, p AttestPolicy) (string, error) {
	if p.StrictFor(platform) {
		p = p.asStrict()
	}
	level, err := validateDevice(platform, att, challenge, holderPubRaw, holderPub, p)
	if err != nil {
		return "", err
	}
	if !p.strict() {
		return LevelUnverified, nil
	}
	return level, nil
}

// ShadowVerdict is what strict mode would decide for this enrolment: "ok" or
// the reason code of the refusal.
func ShadowVerdict(platform string, att Attestation, challenge, holderPubRaw []byte, holderPub *ecdsa.PublicKey, p AttestPolicy) string {
	_, err := validateDevice(platform, att, challenge, holderPubRaw, holderPub, p.asStrict())
	return ReasonOf(err)
}

func validateDevice(platform string, att Attestation, challenge, holderPubRaw []byte, holderPub *ecdsa.PublicKey, p AttestPolicy) (string, error) {
	switch platform {
	case "android":
		if len(att.ChainB64) > 0 {
			return validateAndroidKeystore(att.ChainB64, challenge, holderPub, p)
		}
		if att.IntegrityToken != "" {
			return validatePlayIntegrity(att.IntegrityToken, p)
		}
		return "", refuse("android-no-evidence", "android attestation requires a keystore chain or an integrity token")
	case "ios":
		return validateAppAttest(att, challenge, holderPubRaw, p)
	default:
		return "", refuse("platform", "unsupported platform %q", platform)
	}
}

// ── Android hardware Keystore key attestation ─────────────────────────────

// keyDescription is the leading fields of the Android KeyDescription ASN.1
// SEQUENCE (Google-defined).
type keyDescription struct {
	AttestationVersion       int
	AttestationSecurityLevel asn1.Enumerated
	KeymasterVersion         int
	KeymasterSecurityLevel   asn1.Enumerated
	AttestationChallenge     []byte
	UniqueID                 []byte
	SoftwareEnforced         asn1.RawValue
	TeeEnforced              asn1.RawValue
}

type rootOfTrust struct {
	VerifiedBootKey   []byte
	DeviceLocked      bool
	VerifiedBootState asn1.Enumerated
	Rest              asn1.RawValue `asn1:"optional"`
}

type attestationAppID struct {
	Packages []attestationPackage `asn1:"set"`
	Digests  [][]byte             `asn1:"set"`
}

type attestationPackage struct {
	Name    []byte
	Version int64
}

func validateAndroidKeystore(chainB64 []string, challenge []byte, holderPub *ecdsa.PublicKey, p AttestPolicy) (string, error) {
	if len(chainB64) == 0 || len(chainB64) > 10 {
		return "", refuse("android-chain-shape", "a keystore chain has one to ten certificates")
	}
	certs := make([]*x509.Certificate, 0, len(chainB64))
	for i, b := range chainB64 {
		der, err := base64.StdEncoding.DecodeString(b)
		if err != nil {
			return "", refuse("android-chain-shape", "keystore chain cert %d: bad base64", i)
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return "", refuse("android-chain-shape", "keystore chain cert %d does not parse", i)
		}
		certs = append(certs, c)
	}
	leaf := certs[0]

	// The attested key MUST be the holder key — otherwise the attestation
	// proves nothing about the key we are about to bind into the WIA.
	leafPub, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok || !ecdsaEqual(leafPub, holderPub) {
		return "", refuse("android-not-holder-key", "keystore leaf key does not match the holder key")
	}

	// The KeyDescription: the attestation challenge must be our fresh enrolment
	// challenge (freshness / anti-replay), and the security level tells us
	// StrongBox vs TEE.
	kd, err := parseKeyDescription(leaf)
	if err != nil {
		return "", err
	}
	if !bytesEqual(kd.AttestationChallenge, challenge) {
		return "", refuse("android-challenge", "keystore attestation challenge does not match the enrolment challenge")
	}
	if kd.AttestationSecurityLevel == androidSecuritySoftware {
		return "", refuse("android-not-hardware", "keystore attestation is software-only (not hardware-backed)")
	}
	level := "tee"
	if kd.AttestationSecurityLevel == androidSecurityStrongBox {
		level = "strongbox"
	}
	if !p.AndroidAllowTEE && level != "strongbox" {
		return "", refuse("android-not-strongbox", "policy requires a StrongBox-backed key")
	}

	if p.strict() {
		if err := strictAndroid(certs, kd, p); err != nil {
			return "", err
		}
	}
	return level, nil
}

// strictAndroid is what strict mode adds: the chain reaches Google's roots and
// nothing on it is revoked, the key is hardware-held on a locked device running
// verified software, and it belongs to the wallet signed with the wallet's key.
func strictAndroid(certs []*x509.Certificate, kd *keyDescription, p AttestPolicy) error {
	if len(certs) < 2 {
		return refuse("android-chain-shape", "a keystore chain needs the leaf and at least one issuer")
	}
	inter := x509.NewCertPool()
	for _, c := range certs[1:] {
		inter.AddCert(c)
	}
	// Keystore attestation certs are not TLS certs: no EKU check.
	chains, err := certs[0].Verify(x509.VerifyOptions{
		Roots:         p.androidRoots(),
		Intermediates: inter,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
		CurrentTime:   p.now(),
	})
	if err != nil {
		return refuse("android-chain-root", "keystore chain does not reach Google's roots")
	}
	if p.Revoked == nil {
		return refuse("android-revocation-unknown", "strict mode: no copy of Google's status list")
	}
	for _, c := range chains[0] {
		revoked, err := p.Revoked.Revoked(c.SerialNumber.Text(16))
		if err != nil {
			return refuse("android-revocation-unknown", "revocation status unknown")
		}
		if revoked {
			return refuse("android-revoked", "a certificate in the keystore chain is revoked")
		}
	}

	if kd.AttestationSecurityLevel > androidSecurityStrongBox ||
		kd.KeymasterSecurityLevel < androidSecurityTEE || kd.KeymasterSecurityLevel > androidSecurityStrongBox {
		return refuse("android-not-hardware", "the key is not hardware-backed")
	}
	hw, err := authorizationList(kd.TeeEnforced)
	if err != nil {
		return err
	}
	sw, err := authorizationList(kd.SoftwareEnforced)
	if err != nil {
		return err
	}

	// A locked bootloader running verified software.
	rv, ok := hw[androidTagRootTrust]
	if !ok {
		return refuse("android-root-of-trust", "no hardware root of trust")
	}
	var rot rootOfTrust
	if rest, err := asn1.Unmarshal(rv, &rot); err != nil || len(rest) != 0 {
		return refuse("android-root-of-trust", "the root of trust does not parse")
	}
	if !rot.DeviceLocked || rot.VerifiedBootState != androidBootVerified {
		return refuse("android-device-unlocked", "the device is unlocked or not running verified software")
	}

	// The key belongs to our wallet, signed with our key. The application id
	// is in the software-enforced list, which the hardware still signs.
	av, ok := sw[androidTagAppID]
	if !ok {
		return refuse("android-app-id", "no application id")
	}
	var octets []byte
	if rest, err := asn1.Unmarshal(av, &octets); err != nil || len(rest) != 0 {
		return refuse("android-app-id", "the application id does not parse")
	}
	var id attestationAppID
	if rest, err := asn1.Unmarshal(octets, &id); err != nil || len(rest) != 0 {
		return refuse("android-app-id", "the application id does not parse")
	}
	if len(id.Packages) != 1 || string(id.Packages[0].Name) != p.androidPackage() {
		return refuse("android-other-app", "the key belongs to another app")
	}
	if len(id.Digests) != 1 || !anyEqual(id.Digests[0], p.androidSigners()) {
		return refuse("android-other-signer", "the app is not signed with the wallet's key")
	}
	return nil
}

func parseKeyDescription(leaf *x509.Certificate) (*keyDescription, error) {
	var kd *keyDescription
	for _, ext := range leaf.Extensions {
		if !ext.Id.Equal(oidAndroidKeyAttestation) {
			continue
		}
		if kd != nil {
			return nil, refuse("android-key-description", "two key descriptions")
		}
		kd = new(keyDescription)
		if rest, err := asn1.Unmarshal(ext.Value, kd); err != nil || len(rest) != 0 {
			return nil, refuse("android-key-description", "the key description does not parse")
		}
	}
	if kd == nil {
		return nil, refuse("android-key-description", "keystore leaf has no key-attestation extension")
	}
	return kd, nil
}

// authorizationList splits an AuthorizationList into its explicitly tagged
// elements, keyed by tag; each value is the element's inner DER. A tag that
// appears twice is refused.
func authorizationList(raw asn1.RawValue) (map[int][]byte, error) {
	if raw.Class != asn1.ClassUniversal || raw.Tag != asn1.TagSequence {
		return nil, refuse("android-key-description", "an authorization list is not a sequence")
	}
	out := map[int][]byte{}
	rest := raw.Bytes
	for len(rest) > 0 {
		var el asn1.RawValue
		var err error
		rest, err = asn1.Unmarshal(rest, &el)
		if err != nil || el.Class != asn1.ClassContextSpecific || !el.IsCompound {
			return nil, refuse("android-key-description", "an authorization list element does not parse")
		}
		if _, dup := out[el.Tag]; dup {
			return nil, refuse("android-key-description", "tag %d appears twice", el.Tag)
		}
		out[el.Tag] = el.Bytes
	}
	return out, nil
}

// ── iOS App Attest ────────────────────────────────────────────────────────

type appAttestObject struct {
	Fmt     string `cbor:"fmt"`
	AttStmt struct {
		X5c     [][]byte `cbor:"x5c"`
		Receipt []byte   `cbor:"receipt"`
	} `cbor:"attStmt"`
	AuthData []byte `cbor:"authData"`
}

func validateAppAttest(att Attestation, challenge, holderPubRaw []byte, p AttestPolicy) (string, error) {
	if att.AttObjectB64 == "" {
		return "", refuse("ios-no-evidence", "ios attestation object is required")
	}
	raw, err := decodeB64Any(att.AttObjectB64)
	if err != nil {
		return "", refuse("ios-attestation-shape", "attestation object: bad base64")
	}
	var obj appAttestObject
	if err := cbor.Unmarshal(raw, &obj); err != nil || obj.Fmt != "apple-appattest" {
		// Not a full apple-appattest attestation object, for instance an
		// assertion. Soft tolerates it (the holder proof of possession is then
		// the only binding); strict requires a full attestation object.
		if p.strict() {
			return "", refuse("ios-not-attestation-object", "strict mode: a full App Attest attestation object is required")
		}
		if len(raw) == 0 {
			return "", refuse("ios-no-evidence", "empty ios attestation")
		}
		return "app-attest", nil
	}
	if len(obj.AttStmt.X5c) == 0 {
		return "", refuse("ios-attestation-shape", "attestation has no x5c chain")
	}
	credCert, err := x509.ParseCertificate(obj.AttStmt.X5c[0])
	if err != nil {
		return "", refuse("ios-attestation-shape", "credential cert does not parse")
	}

	// The binding that matters: the App Attest nonce commits to our clientData
	// (challenge ‖ holder_pub), so a genuine, unmodified app on a genuine device
	// vouched for exactly this holder key and this fresh challenge.
	clientData := append(append([]byte{}, challenge...), holderPubRaw...)
	clientDataHash := sha256.Sum256(clientData)
	composite := append(append([]byte{}, obj.AuthData...), clientDataHash[:]...)
	expectedNonce := sha256.Sum256(composite)
	certNonce, err := appleAttestNonce(credCert)
	if err != nil {
		return "", err
	}
	if !bytesEqual(certNonce, expectedNonce[:]) {
		return "", refuse("ios-nonce", "app-attest nonce does not bind this challenge and holder key")
	}

	if p.strict() {
		if err := strictAppAttest(att, &obj, credCert, p); err != nil {
			return "", err
		}
	}
	return "app-attest", nil
}

// strictAppAttest is what strict mode adds (Apple's verification steps): the
// chain reaches Apple's root, the key belongs to our app in a production build,
// it is new (counter 0), and the credential id is the key's own hash and the
// key id the wallet sent.
func strictAppAttest(att Attestation, obj *appAttestObject, credCert *x509.Certificate, p AttestPolicy) error {
	if p.AppleRootPEM == "" {
		return refuse("ios-root-missing", "strict mode: no Apple App Attest root configured")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(p.AppleRootPEM)) {
		return refuse("ios-root-missing", "strict mode: invalid Apple App Attest root PEM")
	}
	inter := x509.NewCertPool()
	for _, der := range obj.AttStmt.X5c[1:] {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return refuse("ios-attestation-shape", "an intermediate certificate does not parse")
		}
		inter.AddCert(c)
	}
	if _, err := credCert.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: inter,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
		CurrentTime:   p.now(),
	}); err != nil {
		return refuse("ios-chain-root", "app-attest chain does not reach Apple's root")
	}
	if p.AppleTeamID == "" || p.AppleBundleID == "" {
		return refuse("ios-app-id-missing", "strict mode: no Apple team/bundle id configured")
	}

	// authData: rpIdHash (32) | flags (1) | counter (4) | aaguid (16) |
	// credentialIdLength (2) | credentialId | public key.
	ad := obj.AuthData
	if len(ad) < 55 {
		return refuse("ios-attestation-shape", "app-attest authData too short")
	}
	appID := sha256.Sum256([]byte(p.AppleTeamID + "." + p.AppleBundleID))
	if !bytesEqual(ad[0:32], appID[:]) {
		return refuse("ios-other-app", "app-attest rpId hash does not match the app id")
	}
	if binary.BigEndian.Uint32(ad[33:37]) != 0 {
		return refuse("ios-counter", "app-attest counter is not zero")
	}
	if !bytes.Equal(ad[37:53], appAttestAAGUID) {
		return refuse("ios-aaguid", "app-attest key is not from a production build")
	}
	n := int(binary.BigEndian.Uint16(ad[53:55]))
	if len(ad) < 55+n {
		return refuse("ios-attestation-shape", "app-attest authData too short for its credential id")
	}
	credID := ad[55 : 55+n]
	credPub, ok := credCert.PublicKey.(*ecdsa.PublicKey)
	if !ok || credPub.Curve != elliptic.P256() {
		return refuse("ios-attestation-shape", "credential key is not P-256")
	}
	point, err := credPub.ECDH()
	if err != nil {
		return refuse("ios-attestation-shape", "credential key is not P-256")
	}
	keyHash := sha256.Sum256(point.Bytes())
	if !bytesEqual(credID, keyHash[:]) {
		return refuse("ios-credential-id", "app-attest credential id is not the key's hash")
	}
	keyID, err := decodeB64Any(att.KeyID)
	if err != nil || !bytesEqual(keyID, keyHash[:]) {
		return refuse("ios-key-id", "app-attest key id does not match the attested key")
	}
	return nil
}

// appleAttestNonce extracts the nonce octet string from the App Attest cred
// cert extension (OID 1.2.840.113635.100.8.2): SEQUENCE { [1] EXPLICIT OCTET STRING }.
func appleAttestNonce(cert *x509.Certificate) ([]byte, error) {
	for _, ext := range cert.Extensions {
		if ext.Id.Equal(oidAppleAppAttestNonce) {
			var seq struct {
				Nonce []byte `asn1:"tag:1,explicit"`
			}
			if _, err := asn1.Unmarshal(ext.Value, &seq); err != nil {
				return nil, refuse("ios-nonce", "app-attest nonce extension does not parse")
			}
			return seq.Nonce, nil
		}
	}
	return nil, refuse("ios-nonce", "app-attest credential cert has no nonce extension")
}

// ── Android Play Integrity (fallback path) ────────────────────────────────

func validatePlayIntegrity(token string, p AttestPolicy) (string, error) {
	if token == "" {
		return "", refuse("android-no-evidence", "empty integrity token")
	}
	if p.strict() {
		// Play Integrity proves the app and device, not that the holder key is
		// hardware-held, so strict mode takes the Keystore chain only.
		return "", refuse("android-play-integrity", "strict mode: use hardware Keystore attestation, not Play Integrity")
	}
	return "play-integrity", nil
}

// ── helpers ───────────────────────────────────────────────────────────────

func ecdsaEqual(a, b *ecdsa.PublicKey) bool {
	return a != nil && b != nil && a.Curve == b.Curve &&
		a.X.Cmp(b.X) == 0 && a.Y.Cmp(b.Y) == 0
}

func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var v byte
	for i := range a {
		v |= a[i] ^ b[i]
	}
	return v == 0
}

func anyEqual(d []byte, set [][]byte) bool {
	for _, s := range set {
		if bytes.Equal(d, s) {
			return true
		}
	}
	return false
}

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

// parseHolderPub decodes a base64url SEC1 uncompressed P-256 point.
func parseHolderPub(b64 string) (*ecdsa.PublicKey, []byte, error) {
	raw, err := base64.RawURLEncoding.DecodeString(b64)
	if err != nil {
		// tolerate padded base64url
		raw, err = base64.URLEncoding.DecodeString(b64)
		if err != nil {
			return nil, nil, fmt.Errorf("holder_pub base64: %w", err)
		}
	}
	x, y := elliptic.Unmarshal(elliptic.P256(), raw)
	if x == nil {
		return nil, nil, errors.New("holder_pub is not a valid P-256 point")
	}
	return &ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}, raw, nil
}
