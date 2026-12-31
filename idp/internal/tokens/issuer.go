// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

// Package tokens handles ES256 JWT signing and JWKS publication.
package tokens

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/hkdf"
)

// Issuer signs JWTs and serves JWKS.
type Issuer struct {
	privateKey *ecdsa.PrivateKey
	keyID      string
	issuerURL  string
	// accountOf names the account behind a live session; see subject.go.
	accountOf AccountResolver
	// voucherKey signs sealed-session vouchers and their statements; see
	// voucher_key.go.
	voucherKey   *ecdsa.PrivateKey
	voucherFirst bool
	// keyCreated: the token key was made by this start, not loaded.
	keyCreated bool
	// otherTokenKeys are published and accepted beside the token key; see
	// other_token_keys.go.
	otherTokenKeys []*ecdsa.PublicKey
	// derivationRoot is what DeriveSecret derives from; see
	// derivation_root.go. Nil: the token key's scalar.
	derivationRoot []byte
	// subjectRoot derives the subjects of the clients on the second root;
	// see subject_root.go. Nil: not loaded, and those subjects are refused.
	subjectRoot []byte
}

// NewIssuer loads an EC P-256 private key from a PEM file and creates an issuer.
// If the file does not exist, a new key is generated and saved.
func NewIssuer(keyPath, issuerURL string) (*Issuer, error) {
	_, statErr := os.Stat(keyPath)
	privKey, err := loadOrCreateKey(keyPath)
	if err != nil {
		return nil, err
	}
	return &Issuer{
		keyCreated: os.IsNotExist(statErr),
		privateKey: privKey,
		keyID:      keyIDOf(&privKey.PublicKey),
		issuerURL:  issuerURL,
	}, nil
}

// keyIDOf derives a stable key ID from a public key.
func keyIDOf(pub *ecdsa.PublicKey) string {
	pubDER, _ := x509.MarshalPKIXPublicKey(pub)
	h := sha256.Sum256(pubDER)
	return base64.RawURLEncoding.EncodeToString(h[:8])
}

// loadOrCreateKey reads an EC P-256 private key from a PEM file, or makes one
// and saves it when there is no such file.
func loadOrCreateKey(keyPath string) (*ecdsa.PrivateKey, error) {
	var privKey *ecdsa.PrivateKey

	data, err := os.ReadFile(keyPath)
	if err != nil {
		if !os.IsNotExist(err) {
			return nil, fmt.Errorf("read key file: %w", err)
		}
		// Generate a new key.
		privKey, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("generate key: %w", err)
		}
		// Save it.
		der, err := x509.MarshalECPrivateKey(privKey)
		if err != nil {
			return nil, fmt.Errorf("marshal key: %w", err)
		}
		pemBlock := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
		if err := os.WriteFile(keyPath, pemBlock, 0o600); err != nil {
			return nil, fmt.Errorf("write key file: %w", err)
		}
	} else {
		block, _ := pem.Decode(data)
		if block == nil {
			return nil, fmt.Errorf("no PEM block found in %s", keyPath)
		}
		// Try PKCS#8 then SEC1.
		if key, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
			var ok bool
			privKey, ok = key.(*ecdsa.PrivateKey)
			if !ok {
				return nil, fmt.Errorf("PKCS#8 key is not ECDSA")
			}
		} else if key, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
			privKey = key
		} else {
			return nil, fmt.Errorf("failed to parse EC key: %v", err)
		}
	}

	if privKey.Curve != elliptic.P256() {
		return nil, fmt.Errorf("only P-256 keys are supported")
	}

	return privKey, nil
}

// IssuerURL returns the configured issuer URL.
func (iss *Issuer) IssuerURL() string {
	return iss.issuerURL
}

// IDTokenClaims are the claims included in an ID token.
type IDTokenClaims struct {
	Subject string
	Email   string
	// EmailVerified is emitted as `email_verified` beside the address. Set it
	// from evidence: a receipt this IdP signed after mailing a code, or a
	// provider's own claim. An address the holder typed is not verified.
	EmailVerified    bool
	Name             string
	Picture          string
	AttestationLevel string
	Audience         string
	Nonce            string
	// AuthTime is when the person proved who they are, where this IdP has
	// evidence of it. Zero, and the `auth_time` claim absent, otherwise.
	AuthTime time.Time

	// AMR is how the person authenticated, as this IdP saw it itself
	// (AuthCode.AMR): ["webauthn"] when the code came out of a passkey
	// ceremony here, with a Privasys ID. Emitted as the standard `amr`
	// claim. Empty, and the claim absent, for a sign-in through another
	// provider, whose methods this IdP cannot vouch for.
	AMR []string

	// ACR is the ACHIEVED authentication context class ("wallet",
	// "gov-fresh"), computed by the token endpoint from what actually
	// happened in the ceremony. Emitted as the standard `acr` claim so
	// relying parties can enforce per-action assurance policy.
	ACR string

	// SID is the unified per-(user, app, device) session id (see
	// `internal/sessions`). When non-empty it is emitted as a top-level
	// `sid` claim on every issued ID/access token. The wallet, the
	// gateway, and resource servers use it as the revocation handle.
	SID string

	// SessionRelay, if set, is emitted into the JWT as a top-level
	// `session` claim plus optional `att_verified` / `att_quote_hash` /
	// `att_oids` claims when those keys are present. Carries the
	// browser→enclave session metadata captured by the wallet during a
	// `mode:"session-relay"` flow.
	SessionRelay map[string]interface{}
}

// IssueIDToken creates a signed OIDC ID token.
func (iss *Issuer) IssueIDToken(claims IDTokenClaims) (string, error) {
	now := time.Now()
	c := jwt.MapClaims{
		"iss":               iss.issuerURL,
		"sub":               claims.Subject,
		"aud":               claims.Audience,
		"iat":               now.Unix(),
		"exp":               now.Add(15 * time.Minute).Unix(),
		"attestation_level": claims.AttestationLevel,
	}
	if claims.Email != "" {
		c["email"] = claims.Email
		// Said honestly, not assumed. This was an unconditional true, so every
		// relying party was told the address had been checked even when the
		// holder had simply typed it into their wallet. It is true when the
		// address carries a verification the IdP itself performed, or one a
		// provider asserted, and false otherwise.
		c["email_verified"] = claims.EmailVerified
	}
	if claims.Name != "" {
		c["name"] = claims.Name
	}
	if claims.Picture != "" {
		c["picture"] = claims.Picture
	}
	if claims.Nonce != "" {
		c["nonce"] = claims.Nonce
	}
	if claims.ACR != "" {
		c["acr"] = claims.ACR
	}
	if !claims.AuthTime.IsZero() {
		c["auth_time"] = claims.AuthTime.Unix()
	}
	if len(claims.AMR) > 0 {
		c["amr"] = claims.AMR
	}
	if claims.SID != "" {
		c["sid"] = claims.SID
	}
	// Browser→enclave session relay metadata (optional). Pulls a
	// well-known subset of keys to the top level for downstream
	// consumers; the full session object is also embedded as `session`.
	if sr := claims.SessionRelay; len(sr) > 0 {
		if v, ok := sr["att_verified"]; ok {
			c["att_verified"] = v
		}
		if v, ok := sr["att_quote_hash"]; ok {
			c["att_quote_hash"] = v
		}
		if v, ok := sr["att_oids"]; ok {
			c["att_oids"] = v
		}
		if v, ok := sr["session"]; ok {
			c["session"] = v
		}
	}
	return iss.sign(c)
}

// IssueAccessToken creates a signed access token (JWT) with optional role and profile claims.
func (iss *Issuer) IssueAccessToken(subject, audience string, roles []string, attributes map[string]string) (string, error) {
	return iss.IssueAccessTokenWithSID(subject, audience, "", roles, attributes)
}

// IssueAccessTokenWithSID is IssueAccessToken plus a top-level `sid`
// claim binding the token to a row in `internal/sessions`. Resource
// servers use this to enforce wallet-driven revocation.
func (iss *Issuer) IssueAccessTokenWithSID(subject, audience, sid string, roles []string, attributes map[string]string) (string, error) {
	return iss.IssueAccessTokenWithTTL(subject, audience, sid, roles, attributes, 15*time.Minute)
}

// IssueAccessTokenWithTTL is IssueAccessTokenWithSID with an explicit
// lifetime, used for long-lived infrastructure service-account tokens
// (e.g. the vault constellation's attestation-server bearer).
func (iss *Issuer) IssueAccessTokenWithTTL(subject, audience, sid string, roles []string, attributes map[string]string, ttl time.Duration) (string, error) {
	return iss.IssueAccessTokenAsserted(subject, audience, sid, roles, attributes, Asserted{}, ttl)
}

// Asserted is what the identity provider itself states on an access token,
// beside the person's attributes: which client the token was issued to
// (azp), which client acted for the person (act), and, on a platform token,
// the account. A verifier and an app's runtime rely on each of them, so none
// is ever taken from an attribute.
type Asserted struct {
	AuthorizedParty string // azp
	Actor           string // act: {"client_id": Actor}
	Account         string // privasys_account
}

// protectedClaims are the claims a verifier or a runtime relies on. An
// attribute never writes one, whatever its name: the identity provider sets
// them itself, from what it checked.
var protectedClaims = map[string]bool{
	"iss": true, "sub": true, "aud": true, "iat": true, "exp": true, "nbf": true, "typ": true,
	"sid": true, "roles": true, "jti": true,
	ClaimActor: true, "azp": true, ClaimPrivasysAccount: true,
	"vault_op": true, "nonce": true, "amr": true, "acr": true, "cnf": true, "auth_time": true,
	ClaimAppOwner: true,
}

// ClaimAppOwner names the app whose policy an approval token approves, when
// the approver holds that app's owner role at the token's audience as the
// token is issued. Only an approval of an app's policy carries it
// (IssueVaultApprovalToken). It is not a role and opens nothing by itself.
const ClaimAppOwner = "app_owner"

// IssueAccessTokenAsserted is IssueAccessTokenWithTTL with the claims the
// identity provider asserts itself (Asserted).
func (iss *Issuer) IssueAccessTokenAsserted(subject, audience, sid string, roles []string, attributes map[string]string, asserted Asserted, ttl time.Duration) (string, error) {
	now := time.Now()
	c := jwt.MapClaims{
		"iss": iss.issuerURL,
		"sub": subject,
		"aud": audience,
		"iat": now.Unix(),
		"exp": now.Add(ttl).Unix(),
		"typ": "at+jwt",
	}
	if sid != "" {
		c["sid"] = sid
	}
	if len(roles) > 0 {
		c["roles"] = roles
	}
	for k, v := range attributes {
		if v == "" {
			continue
		}
		// An attribute never writes what the token is: who it is for, who
		// it names, when, its session, who acted, or how the person proved
		// who they are.
		if protectedClaims[k] {
			continue
		}
		c[k] = claimValue(k, v)
	}
	if asserted.AuthorizedParty != "" {
		c["azp"] = asserted.AuthorizedParty
	}
	if asserted.Actor != "" {
		c[ClaimActor] = map[string]interface{}{"client_id": asserted.Actor}
	}
	if asserted.Account != "" {
		c[ClaimPrivasysAccount] = asserted.Account
	}
	return iss.sign(c)
}

// ClaimActor names the client that acted for the person (RFC 8693 `act`),
// on a token a tool client was issued for an app the person reached through
// it. Set only by the identity provider's tool path; an app's runtime tells a
// tool's token from the app's own sign-in by it.
const ClaimActor = "act"

// IssueVaultApprovalToken issues a short-lived, operation-bound access token
// for the Enclave Vault promote step-up (the vault promote-step-up design). The caller
// proved a fresh WebAuthn assertion bound to `vaultOp`, so the token carries
// `amr:["webauthn"]` plus the `vault_op`/`nonce` the vault recomputes and
// checks against the operation it is being asked to promote. `iat`/`exp` are
// fixed by the begin step (they are inputs to the binding) and passed through
// verbatim. appOwner is the app the approver owns (ClaimAppOwner), or "" for
// no such claim.
func (iss *Issuer) IssueVaultApprovalToken(subject, audience, vaultOp, nonce, appOwner string, iat, exp int64) (string, error) {
	c := jwt.MapClaims{
		"iss":      iss.issuerURL,
		"sub":      subject,
		"aud":      audience,
		"iat":      iat,
		"exp":      exp,
		"typ":      "at+jwt",
		"amr":      []string{"webauthn"},
		"vault_op": vaultOp,
		"nonce":    nonce,
	}
	if appOwner != "" {
		c[ClaimAppOwner] = appOwner
	}
	return iss.sign(c)
}

// KeyCreationGrant carries the claims of a vault key-creation grant. The
// owner (`sub`) holds governance of the key; the caller presenting the grant
// to the vault only holds the material and is bound to it by attested app-id
// (OID 3.6 == the scope's app-id) or a holder-of-key `cnf`.
type KeyCreationGrant struct {
	Owner      string          // the privasys.id sub that governs the key
	Scope      string          // e.g. apps.privasys.org/<app-id> or users/<sub>
	KeyType    string          // Aes256GcmKey | P256SigningKey | HmacSha256Key
	Exportable bool            // whether the key may ever be exported
	Policy     json.RawMessage // the full vault KeyPolicy, embedded verbatim
	CnfX5tS256 string          // optional base64url SHA-256 of the caller's RA-TLS leaf
	Exp        int64           // expiry (unix seconds)
	// Platform is the platform audience of the control plane that asked for
	// the grant, e.g. privasys-platform or privasys-platform-test. A vault
	// accepts only a grant for its own platform.
	Platform string
}

// IssueKeyCreationGrant signs a single-call vault key-creation grant
// (`aud = privasys-vault-keycreate`). The policy is embedded verbatim; the
// vault validates it and checks that its owner principal matches `sub`.
func (iss *Issuer) IssueKeyCreationGrant(g KeyCreationGrant) (string, error) {
	now := time.Now().Unix()
	c := jwt.MapClaims{
		"iss":        iss.issuerURL,
		"aud":        "privasys-vault-keycreate",
		"sub":        g.Owner,
		"scope":      g.Scope,
		"key_type":   g.KeyType,
		"exportable": g.Exportable,
		"policy":     g.Policy,
		"iat":        now,
		"exp":        g.Exp,
	}
	if g.CnfX5tS256 != "" {
		c["cnf"] = map[string]string{"x5t#S256": g.CnfX5tS256}
	}
	if g.Platform != "" {
		c["platform"] = g.Platform
	}
	return iss.sign(c)
}

// WIAClaims are the claims of a Wallet Instance Attestation (WIA). The WIA
// identifies a wallet INSTANCE, never an account (§3.3 of attribute-billing):
// `cnf.jwk` is the attested, pairwise-neutral hardware holder key and there is
// no `sub`. A verifier requires a valid WIA (and cnf.jwk == holder_pub) before
// issuing an IVR or a disclosure, so free identity verification is wallet-only
// by construction.
type WIAClaims struct {
	HolderJWK     map[string]interface{} // cnf.jwk — the attested hardware holder key
	Level         string                 // attested security level (strongbox|tee|app-attest)
	Platform      string                 // ios | android
	WalletVersion string
	// KeyProtection is how the holder key gates its use: biometric | passcode.
	KeyProtection string
	TTL           time.Duration
}

// VoucherClaims are the claims of a paid disclosure voucher (the attribute
// marketplace toll booth). The IdP mints one at attribute-request time after
// reserving the RP's credits; the wallet passes it to the issuing enclave,
// which refuses to mint a disclosure without a valid voucher and stamps its
// `jti` into the token evidence. It carries NO user identity — only the paying
// RP, the provider it is spent with, and the claims it covers (§7 privacy
// invariants).
type VoucherClaims struct {
	JTI      string   // reservation key + evidence anchor (ledger settles on this)
	RPID     string   // the paying relying party; the enclave checks == request rp_id
	Provider string   // provider namespace; the enclave checks == its own provider
	Claims   []string // namespaced attribute keys this voucher covers
	Credits  int64    // total price reserved (audit; the enclave does not price)
	TTL      time.Duration
}

// IssueVoucher signs a disclosure voucher with the IdP's OIDC key (typ =
// "voucher+jwt"); the issuing enclave verifies it against the IdP JWKS
// provisioned into it (like the CSCA anchors and the wallet-provider JWKS).
func (iss *Issuer) IssueVoucher(c VoucherClaims) (string, error) {
	now := time.Now()
	ttl := c.TTL
	if ttl <= 0 {
		ttl = 10 * time.Minute
	}
	claims := jwt.MapClaims{
		"iss":      iss.issuerURL,
		"iat":      now.Unix(),
		"exp":      now.Add(ttl).Unix(),
		"jti":      c.JTI,
		"rp_id":    c.RPID,
		"provider": c.Provider,
		"claims":   c.Claims,
		"credits":  c.Credits,
		"v":        1,
	}
	return iss.signTyp(claims, "voucher+jwt")
}

// DeriveSecret returns a 32-byte secret for one named purpose, derived with
// HKDF-SHA256 from the derivation root (derivation_root.go). A purpose that
// needs its own key (a MAC over records it keeps, say) gets one without
// another file to provision and back up. It stays the same when the token key
// is replaced. An issuer given no root derives from its key's scalar, as every
// issuer did before the root existed.
func (iss *Issuer) DeriveSecret(purpose string) []byte {
	ikm := iss.derivationRoot
	if ikm == nil {
		ikm = iss.privateKey.D.FillBytes(make([]byte, 32))
	}
	return DeriveSecretFrom(ikm, purpose)
}

// DeriveSecretFrom is DeriveSecret under a given root.
func DeriveSecretFrom(root []byte, purpose string) []byte {
	out := make([]byte, 32)
	r := hkdf.New(sha256.New, root, nil, []byte("privasys-idp/"+purpose))
	if _, err := io.ReadFull(r, out); err != nil {
		// HKDF-SHA256 yields up to 8160 bytes; 32 cannot fail.
		panic(err)
	}
	return out
}

// IssueWIA signs a Wallet Instance Attestation with the wallet-provider key
// (typ = "wia+jwt"). Verifiers resolve the signing key via the wallet-provider
// JWKS provisioned into them (like the CSCA anchors) and check cnf.jwk against
// the holder key presented on the request.
func (iss *Issuer) IssueWIA(c WIAClaims) (string, error) {
	now := time.Now()
	ttl := c.TTL
	if ttl <= 0 {
		ttl = 48 * time.Hour
	}
	claims := jwt.MapClaims{
		"iss": iss.issuerURL,
		"iat": now.Unix(),
		"exp": now.Add(ttl).Unix(),
		"cnf": map[string]interface{}{"jwk": c.HolderJWK},
	}
	if c.Level != "" {
		claims["level"] = c.Level
	}
	if c.Platform != "" {
		claims["platform"] = c.Platform
	}
	if c.WalletVersion != "" {
		claims["wallet_version"] = c.WalletVersion
	}
	if c.KeyProtection != "" {
		claims["key_protection"] = c.KeyProtection
	}
	return iss.signTyp(claims, "wia+jwt")
}

// IssueKeyAttestation signs privasys.id's statement that it checked an iOS
// App Attest assertion over a holder key (keyHash, its RFC 7638 thumbprint)
// and a verifier c_nonce (F5, section 3), with the wallet-provider key the
// verifier pins. The header is exactly {alg, kid, typ} and the payload exactly
// {key_hash, c_nonce, platform, iat}: no account, no device, no expiry (the
// verifier allows five minutes from iat).
func (iss *Issuer) IssueKeyAttestation(keyHash, cNonce string, now time.Time) (string, error) {
	if keyHash == "" || cNonce == "" {
		return "", fmt.Errorf("key attestation: key_hash and c_nonce are required")
	}
	return iss.signTyp(map[string]interface{}{
		"key_hash": keyHash,
		"c_nonce":  cNonce,
		"platform": "ios",
		"iat":      now.Unix(),
	}, "privasys-key-attestation+jwt")
}

// SpendTokenClaims are the claims of a SPEND TOKEN: the user (`sub`) has
// allowed the app (`azp`) to spend their credits under `cap` per month, and
// the token is bound (`cnf.jwk`) to the app's spend key so only the holder
// of that key can produce the per-request proofs a callee demands. `sid`
// is the consent session, the revocation handle every callee already polls.
type SpendTokenClaims struct {
	Subject string
	AppID   string
	SID     string
	// Ledger is the per-consent handle the platform's billing layer debits
	// by (see IssueLedgerHandleStatement). Callees forward it with usage;
	// nothing maps the subject to an account.
	Ledger   string
	Cap      int64
	Cnf      map[string]interface{} // the app's public spend key (EC P-256 JWK)
	IssuedAt time.Time
	Expiry   time.Time
	JTI      string
}

// IssueSpendToken signs a spend token (typ = "spend+jwt") with the OIDC
// key, so a callee verifies it against the JWKS it already trusts.
func (iss *Issuer) IssueSpendToken(c SpendTokenClaims) (string, error) {
	if c.Subject == "" || c.AppID == "" || c.SID == "" || len(c.Cnf) == 0 {
		return "", fmt.Errorf("spend token: subject, app, sid and cnf are required")
	}
	iat := c.IssuedAt
	if iat.IsZero() {
		iat = time.Now()
	}
	exp := c.Expiry
	if exp.IsZero() {
		exp = iat.Add(24 * time.Hour)
	}
	claims := jwt.MapClaims{
		"iss": iss.issuerURL,
		"sub": c.Subject,
		"azp": c.AppID,
		"sid": c.SID,
		"cap": c.Cap,
		"iat": iat.Unix(),
		"exp": exp.Unix(),
		"cnf": map[string]interface{}{"jwk": c.Cnf},
		"v":   1,
	}
	if c.JTI != "" {
		claims["jti"] = c.JTI
	}
	if c.Ledger != "" {
		claims["ledger"] = c.Ledger
	}
	return iss.signTyp(claims, "spend+jwt")
}

// LedgerHandleStatement is what the IdP tells the platform's billing layer
// when a holder grants (or withdraws) an app's consent to spend: which
// account this handle debits, for which app, under which cap. It is the
// ONLY place the account behind a spend token is named, it is signed by
// the IdP and verified against its JWKS, and it carries the holder's own
// signature over handle‖app_id‖cap as the evidence that the holder, not the
// IdP alone, bound their money to this handle.
type LedgerHandleStatement struct {
	Kind      string // "register" | "revoke"
	Handle    string
	Account   string
	AppID     string
	Cap       int64
	SID       string
	WalletSig string // base64url raw P-256 signature by the holder key, or ""
	HolderPub string // base64url SEC1 point of that key, or ""
	IssuedAt  time.Time
	JTI       string
}

// LedgerHandleTyp is the JOSE typ of a ledger-handle statement.
const LedgerHandleTyp = "ledger-handle+jwt"

// IssueLedgerHandleStatement signs a statement (typ = "ledger-handle+jwt").
// It is not an access token: its audience is the billing layer and no
// resource server accepts it.
func (iss *Issuer) IssueLedgerHandleStatement(s LedgerHandleStatement) (string, error) {
	if s.Handle == "" || s.Account == "" || s.AppID == "" || (s.Kind != "register" && s.Kind != "revoke") {
		return "", fmt.Errorf("ledger handle statement: kind, handle, account and app are required")
	}
	iat := s.IssuedAt
	if iat.IsZero() {
		iat = time.Now()
	}
	claims := jwt.MapClaims{
		"iss":     iss.issuerURL,
		"aud":     "privasys-billing",
		"typ":     LedgerHandleTyp,
		"kind":    s.Kind,
		"ledger":  s.Handle,
		"account": s.Account,
		"app_id":  s.AppID,
		"cap":     s.Cap,
		"iat":     iat.Unix(),
		"exp":     iat.Add(24 * time.Hour).Unix(),
		"v":       1,
	}
	if s.SID != "" {
		claims["sid"] = s.SID
	}
	if s.WalletSig != "" {
		claims["wallet_sig"] = s.WalletSig
		claims["holder_pub"] = s.HolderPub
	}
	if s.JTI != "" {
		claims["jti"] = s.JTI
	}
	return iss.signTyp(claims, LedgerHandleTyp)
}

// DisclosureClaims are the claims of a DISCLOSURE: the holder (`sub`)
// approved, in their wallet, giving these attribute values to one app, for
// the stated purpose. The app asked for them itself (a share link it opens
// for the holder, say) rather than through a browser sign-in.
type DisclosureClaims struct {
	Subject    string
	AppID      string
	Attributes map[string]string
	Purpose    string
	IssuedAt   time.Time
	Expiry     time.Time
	JTI        string
}

// IssueDisclosure signs a disclosure (typ = "disclosure+jwt"). It is not an
// access token and must never work as one: its audience is
// "disclosure:<app id>", which no resource server accepts, it carries no
// roles and no session, and it lives for minutes. The values sit under
// `attrs`, keyed by the claim names a token would carry them under.
func (iss *Issuer) IssueDisclosure(c DisclosureClaims) (string, error) {
	if c.Subject == "" || c.AppID == "" {
		return "", fmt.Errorf("disclosure: subject and app are required")
	}
	iat := c.IssuedAt
	if iat.IsZero() {
		iat = time.Now()
	}
	exp := c.Expiry
	if exp.IsZero() {
		exp = iat.Add(5 * time.Minute)
	}
	attrs := c.Attributes
	if attrs == nil {
		attrs = map[string]string{}
	}
	claims := jwt.MapClaims{
		"iss":   iss.issuerURL,
		"sub":   c.Subject,
		"aud":   "disclosure:" + c.AppID,
		"iat":   iat.Unix(),
		"exp":   exp.Unix(),
		"attrs": attrs,
		"v":     1,
	}
	if c.Purpose != "" {
		claims["purpose"] = c.Purpose
	}
	if c.JTI != "" {
		claims["jti"] = c.JTI
	}
	return iss.signTyp(claims, "disclosure+jwt")
}

// ECPublicJWK renders a P-256 public key as a minimal EC public JWK
// (kty/crv/x/y with fixed 32-byte coordinates) — the exact `cnf.jwk` shape the
// verifier compares against the holder key it is handed.
func ECPublicJWK(pub *ecdsa.PublicKey) map[string]interface{} {
	xBytes := pub.X.Bytes()
	yBytes := pub.Y.Bytes()
	x := make([]byte, 32)
	y := make([]byte, 32)
	copy(x[32-len(xBytes):], xBytes)
	copy(y[32-len(yBytes):], yBytes)
	return map[string]interface{}{
		"kty": "EC",
		"crv": "P-256",
		"x":   base64.RawURLEncoding.EncodeToString(x),
		"y":   base64.RawURLEncoding.EncodeToString(y),
	}
}

// PlatformAudience is the audience of the platform's own tokens: the ones
// the IdP's first-party clients (the account page, the wallet, the portal,
// the CLI, the control plane's service account) are issued. A client with its
// own subjects is never issued it (ownClientAudience).
const PlatformAudience = "privasys-platform"

// platformAudiences are the audiences treated as the platform's own:
// PlatformAudience, plus any set with SetPlatformAudiences (a test
// environment's, e.g. "privasys-platform-test", so its roles live in their
// own namespace on the same IdP and accounts).
var platformAudiences = []string{PlatformAudience}

// SetPlatformAudiences adds extra platform audiences. PlatformAudience is
// always one of them. Call once at start-up.
func SetPlatformAudiences(extra []string) {
	list := []string{PlatformAudience}
	for _, a := range extra {
		a = strings.TrimSpace(a)
		if a != "" && !slices.Contains(list, a) {
			list = append(list, a)
		}
	}
	platformAudiences = list
}

// PlatformAudiences lists the platform audiences.
func PlatformAudiences() []string { return slices.Clone(platformAudiences) }

// IsPlatformAudience reports whether aud is one of the platform audiences.
func IsPlatformAudience(aud string) bool { return slices.Contains(platformAudiences, aud) }

// accessTokenTyp is the `typ` claim every access token carries.
const accessTokenTyp = "at+jwt"

// verifySigned checks a JWT's signature against this issuer's token key, or a
// listed other token key the token names (other_token_keys.go), its
// expiry (required), and that its JOSE `typ` header is `typ` ("" accepts a
// token with no typ header or "JWT").
func (iss *Issuer) verifySigned(tokenStr, typ string) (jwt.MapClaims, error) {
	token, err := jwt.Parse(tokenStr, func(t *jwt.Token) (interface{}, error) {
		if _, ok := t.Method.(*jwt.SigningMethodECDSA); !ok {
			return nil, fmt.Errorf("unexpected signing method: %v", t.Header["alg"])
		}
		got, _ := t.Header["typ"].(string)
		if typ == "" && strings.EqualFold(got, "JWT") {
			got = ""
		}
		if got != typ {
			return nil, fmt.Errorf("unexpected token type %q", got)
		}
		kid, _ := t.Header["kid"].(string)
		return iss.tokenKeyFor(kid), nil
	}, jwt.WithValidMethods([]string{"ES256"}), jwt.WithExpirationRequired())
	if err != nil {
		return nil, err
	}
	claims, ok := token.Claims.(jwt.MapClaims)
	if !ok || !token.Valid {
		return nil, fmt.Errorf("invalid token")
	}
	return claims, nil
}

// VerifySignedTyp verifies a token of one explicit JOSE type this issuer
// signs (e.g. "wia+jwt"): signature, required expiry and the typ header.
// It is never a bearer check; use VerifyAccessToken for that.
func (iss *Issuer) VerifySignedTyp(tokenStr, typ string) (map[string]interface{}, error) {
	if typ == "" {
		return nil, fmt.Errorf("a token type is required")
	}
	return iss.verifySigned(tokenStr, typ)
}

// VerifyPlatformAccessToken is VerifyAccessToken for the IdP's own account
// endpoints: the token must also be for the platform audience. A token
// issued to an app with its own subjects (its own client id, "app:<id>") is
// that app's to use at the app, never the account's credential here. A
// client still in the legacy shared sector is issued the platform audience
// (oidc.go), so its tokens still pass.
func (iss *Issuer) VerifyPlatformAccessToken(tokenStr string) (map[string]interface{}, error) {
	return iss.VerifyAccessTokenFor(tokenStr, IsPlatformAudience)
}

// VerifyAccessTokenFor is VerifyAccessToken for an endpoint that accepts the
// audiences `accepted` names.
func (iss *Issuer) VerifyAccessTokenFor(tokenStr string, accepted func(aud string) bool) (map[string]interface{}, error) {
	claims, err := iss.VerifyAccessToken(tokenStr)
	if err != nil {
		return nil, err
	}
	aud, err := jwt.MapClaims(claims).GetAudience()
	if err != nil || !slices.ContainsFunc([]string(aud), accepted) {
		return nil, fmt.Errorf("the token's audience is not accepted here")
	}
	// A vault approval token authorises one vault operation, for minutes; it
	// is not the account's credential here (IssueVaultApprovalToken).
	if _, ok := claims["vault_op"]; ok {
		return nil, fmt.Errorf("an operation-bound token is not a bearer here")
	}
	return claims, nil
}

// VerifyAccessToken parses and validates an ACCESS TOKEN signed by this
// issuer: signature, required expiry, the default JOSE typ header ("JWT",
// or none) and the `typ` claim "at+jwt". Everything else this key
// signs (spend tokens, disclosures, form answers, approvals, receipts,
// vouchers, WIAs, ledger-handle statements, key-creation grants) carries an
// explicit typ header or no typ claim, and is refused here. It does not check
// the audience; account endpoints use VerifyPlatformAccessToken.
func (iss *Issuer) VerifyAccessToken(tokenStr string) (map[string]interface{}, error) {
	claims, err := iss.verifySigned(tokenStr, "")
	if err != nil {
		return nil, err
	}
	if typ, _ := claims["typ"].(string); typ != accessTokenTyp {
		return nil, fmt.Errorf("not an access token")
	}
	// Every caller of this inside the IdP looks the account up by "sub". A
	// token issued to a client in its own sector carries that sector's
	// subject, which the IdP cannot invert: the account comes from the
	// SESSION the token names (`sid`), so a revoked session's token stops
	// naming anyone, or from privasys_account on a platform-audience token.
	// A token with neither is a shared-sector token, whose subject is the
	// account. What was issued is kept for the one caller that echoes it
	// back (userinfo).
	if sub, _ := claims["sub"].(string); sub != "" {
		claims[ClaimSubjectAsIssued] = sub
		account, err := iss.accountOfClaims(claims)
		if err != nil {
			return nil, err
		}
		claims["sub"] = account
	}
	return claims, nil
}

// accountOfClaims names the account a verified token acts for (see
// VerifyAccessToken).
func (iss *Issuer) accountOfClaims(claims jwt.MapClaims) (string, error) {
	if sid, _ := claims["sid"].(string); sid != "" && iss.accountOf != nil {
		account, ok := iss.accountOf(sid)
		if !ok {
			return "", fmt.Errorf("session revoked or expired")
		}
		return account, nil
	}
	if account, _ := claims[ClaimPrivasysAccount].(string); account != "" {
		return account, nil
	}
	sub, _ := claims["sub"].(string)
	return sub, nil
}

func (iss *Issuer) sign(claims map[string]interface{}) (string, error) {
	if err := refuseEmptySubject(claims); err != nil {
		return "", err
	}
	token := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims(claims))
	token.Header["kid"] = iss.keyID
	return token.SignedString(iss.privateKey)
}

// signTyp is sign with an explicit JOSE `typ` header (e.g. "wia+jwt").
func (iss *Issuer) signTyp(claims map[string]interface{}, typ string) (string, error) {
	return signTypWith(iss.privateKey, claims, typ)
}

func signTypWith(key *ecdsa.PrivateKey, claims map[string]interface{}, typ string) (string, error) {
	if err := refuseEmptySubject(claims); err != nil {
		return "", err
	}
	token := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims(claims))
	token.Header["kid"] = keyIDOf(&key.PublicKey)
	if typ != "" {
		token.Header["typ"] = typ
	}
	return token.SignedString(key)
}

// ErrEmptySubject refuses a token whose "sub" is present but empty: what
// SubjectFor gives when it cannot derive a subject (a client on the subject
// root while none is loaded, or a sector it does not know). A token is never
// signed for nobody, and never for the account id in its place.
var ErrEmptySubject = errors.New("tokens: no subject for this client")

func refuseEmptySubject(claims map[string]interface{}) error {
	if v, ok := claims["sub"]; ok {
		if s, isString := v.(string); !isString || s == "" {
			return ErrEmptySubject
		}
	}
	return nil
}

// PublicKey returns the key that signs tokens.
func (iss *Issuer) PublicKey() *ecdsa.PublicKey {
	return &iss.privateKey.PublicKey
}

// signRaw produces an ES256 (ECDSA-P-256-SHA-256) signature over the given
// message bytes as the raw 64-byte R||S concatenation (NOT DER).
func signRaw(key *ecdsa.PrivateKey, msg []byte) ([]byte, error) {
	digest := sha256.Sum256(msg)
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		return nil, fmt.Errorf("sign: %w", err)
	}
	out := make([]byte, 64)
	r.FillBytes(out[:32])
	s.FillBytes(out[32:])
	return out, nil
}

// HandleJWKS serves the public key in JWK Set format.
func (iss *Issuer) HandleJWKS(w http.ResponseWriter, r *http.Request) {
	keys := []map[string]interface{}{}
	for _, pub := range iss.publishedKeys() {
		keys = append(keys, map[string]interface{}{
			"kty": "EC",
			"crv": "P-256",
			"use": "sig",
			"alg": "ES256",
			"kid": keyIDOf(pub),
			"x":   base64.RawURLEncoding.EncodeToString(pub.X.FillBytes(make([]byte, 32))),
			"y":   base64.RawURLEncoding.EncodeToString(pub.Y.FillBytes(make([]byte, 32))),
		})
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	json.NewEncoder(w).Encode(map[string]interface{}{"keys": keys})
}

// AppFormAnswerClaims is the holder's answer to one app form.
type AppFormAnswerClaims struct {
	// Subject is the subject the app addressed the form to, in its own terms.
	Subject    string
	AppID      string
	FormID     string
	FormDigest string
	Action     string
	JTI        string
}

// AppFormAnswerTTL is how long an answer token is good for: long enough for
// the wallet to reach the app, too short to be worth keeping.
const AppFormAnswerTTL = 5 * time.Minute

// IssueAppFormAnswer signs the holder's answer to an app form
// (typ = "app-form-answer+jwt"). Like a disclosure, it must never work as an
// access token: its audience is "app-form:<app id>", it carries no roles and
// no session, and it lives for minutes. It commits to the exact form (its
// digest) and the one action the holder chose, so the app can check both.
func (iss *Issuer) IssueAppFormAnswer(c AppFormAnswerClaims) (string, error) {
	if c.Subject == "" || c.AppID == "" || c.FormID == "" || c.FormDigest == "" || c.Action == "" || c.JTI == "" {
		return "", fmt.Errorf("app form answer: every field is required")
	}
	now := time.Now()
	return iss.signTyp(jwt.MapClaims{
		"iss":         iss.issuerURL,
		"sub":         c.Subject,
		"aud":         "app-form:" + c.AppID,
		"iat":         now.Unix(),
		"exp":         now.Add(AppFormAnswerTTL).Unix(),
		"jti":         c.JTI,
		"form_id":     c.FormID,
		"form_digest": c.FormDigest,
		"action":      c.Action,
		"v":           1,
	}, "app-form-answer+jwt")
}

// OpApprovalClaims is the holder's answer to one approval: an app's act,
// approved or declined, at an assurance the token states.
type OpApprovalClaims struct {
	// Subject is the subject the app addressed, in its own terms.
	Subject        string
	AppID          string
	ApprovalID     string
	ApprovalDigest string
	ActDigest      string
	Decision       string
	// ACR is the assurance reached ("device" or "gov-presence"); AMR how the
	// holder signed (always "webauthn", plus "face" when a presence check
	// ran).
	ACR string
	AMR []string
	// Presence, for gov-presence, is the identity verifier's holder_present
	// token, carried so the app can keep it as its own receipt.
	Presence string
	JTI      string
}

// OpApprovalTTL is how long an approval token is good for.
const OpApprovalTTL = 5 * time.Minute

// IssueOpApproval signs the holder's answer to an approval
// (typ = "op-approval+jwt"). Never an access token: its audience is
// "approval:<app id>", it carries no roles and no session, and it lives for
// minutes. It commits to the approval as sent (its digest), the act (the
// app's own digest of it) and the one decision.
func (iss *Issuer) IssueOpApproval(c OpApprovalClaims) (string, error) {
	if c.Subject == "" || c.AppID == "" || c.ApprovalID == "" || c.ApprovalDigest == "" ||
		c.ActDigest == "" || c.Decision == "" || c.ACR == "" || len(c.AMR) == 0 || c.JTI == "" {
		return "", fmt.Errorf("op approval: every field is required")
	}
	now := time.Now()
	claims := jwt.MapClaims{
		"iss":             iss.issuerURL,
		"sub":             c.Subject,
		"aud":             "approval:" + c.AppID,
		"iat":             now.Unix(),
		"exp":             now.Add(OpApprovalTTL).Unix(),
		"jti":             c.JTI,
		"approval_id":     c.ApprovalID,
		"approval_digest": c.ApprovalDigest,
		"act_digest":      c.ActDigest,
		"decision":        c.Decision,
		"acr":             c.ACR,
		"amr":             c.AMR,
		"v":               1,
	}
	if c.Presence != "" {
		claims["presence"] = c.Presence
	}
	return iss.signTyp(claims, "op-approval+jwt")
}

// claimValue is how an attribute appears in a token. Attributes travel as
// strings; an object-valued one (the OIDC address claim) is carried as its
// JSON and emitted as the object OIDC Core 5.1.1 defines. Anything that is
// not a JSON object stays the string it arrived as.
func claimValue(key, v string) interface{} {
	if key != "address" || !strings.HasPrefix(strings.TrimSpace(v), "{") {
		return v
	}
	var obj map[string]interface{}
	if err := json.Unmarshal([]byte(v), &obj); err != nil {
		return v
	}
	return obj
}
