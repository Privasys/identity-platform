// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package config

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

// Config holds all IdP configuration.
type Config struct {
	Port           int
	IssuerURL      string // e.g. https://privasys.id
	RPID           string // FIDO2 relying party ID (e.g. privasys.id)
	RPOrigins      []string
	SigningKeyPath string // Path to EC P-256 private key PEM
	DBPath         string // SQLite database path

	// The per-app subjects and the other derived secrets come from a root of
	// their own (tokens.UseDerivationRoot), so the token key can be replaced.
	DerivationRootPath     string // the root's file; empty: derive from the token key's scalar
	DerivationRootRequired bool   // a missing file stops the start; set before the token key is replaced
	// The subject root (tokens.UseSubjectRoot): the subjects of every client
	// given its own sector since it exists. Never created by the IdP.
	SubjectRootPath     string // the root's file; absent: no client can be given its own subjects
	SubjectRootRequired bool   // a missing file stops the start
	// The clients that may ask for an owner-binding statement (comma list;
	// empty: none). See internal/ownerbinding.
	OwnerBindingClients string

	// Public keys published and accepted beside the token key, for replacing
	// it without a gap (tokens.UseOtherTokenKeys). Empty: none.
	OtherTokenKeysPath string

	// Sealed-session vouchers are used with a key of their own, published in
	// the JWKS beside the token key, and by a sign-in frame that proves its
	// browser's key (internal/framekey, oidc.FrameKeys).
	VoucherKeyPath      string // the voucher key PEM; empty: no voucher key
	VoucherKeyFirst     bool   // publish it before the token key, and sign vouchers with it
	FrameKeys           string // "off" (default) | "record" | "tie"
	FrameKeysLegacyDate string // until when older refresh tokens may add a key (2006-01-02)

	AdminToken     string // Bearer token for admin endpoints
	BrokerURL      string // WebSocket broker URL (for push notifications)
	BootstrapAdmin string // User ID to auto-grant privasys-platform:admin on startup

	// Social IdP configuration
	GitHubClientID        string
	GitHubClientSecret    string
	GoogleClientID        string
	GoogleClientSecret    string
	MicrosoftClientID     string
	MicrosoftClientSecret string
	LinkedInClientID      string
	LinkedInClientSecret  string

	// Email verification (Microsoft Graph API).
	AzureTenantID     string
	AzureClientID     string
	AzureClientSecret string
	MailSender        string // Sender email address (default: no-reply@privasys.org)
	// Where wallet error reports are forwarded. The wallet shows this address
	// to the holder before they send, from its own constant (REPORT_INBOX), so
	// changing it here without changing it there makes the wallet state a
	// destination the server does not use.
	SupportEmail string

	// Wallet Instance Attestation (WIA). The IdP, as wallet provider, attests
	// the wallet's hardware holder key and issues a short-lived WIA JWT the
	// verifier enclave requires. See attribute-billing-plan §3.
	WIASigningKeyPath  string // wallet-provider signing key PEM (distinct from the OIDC key)
	WIAAttestationMode string // "strict" (default) | "soft", which must be set by name
	WIAStrictPlatforms string // in soft mode, platforms checked strictly anyway: "ios", "android", comma-separated
	WIATTLHours        int    // WIA lifetime in hours (24–72)
	AppleTeamID        string
	AppleBundleID      string
	AppleAppAttestRoot string // Apple App Attest Root CA (PEM or path); required for strict iOS
	AndroidAllowTEE    bool   // when false, require StrongBox (reject plain TEE)

	// AttributeVerifierJWKS pins the Privasys Attribute Verifier's signing
	// keys (a JWKS document): its disclosures decide email_verified on the
	// wallet path. Empty: no disclosure proves anything.
	AttributeVerifierJWKS string

	// F5 presentations (internal/f5): the verifier's issuer origin, its
	// current key pair (a JWKS of one ES256 and one ML-DSA-65 key) and the
	// pins read from its attested certificate ("es256=<hex>,mldsa65=<hex>",
	// OIDs 5.4.3 and 5.4.4). All three or none; none keeps the path dormant.
	// Set at the verifier's cut-off release, never with dev verifier keys.
	F5VerifierIssuer string
	F5VerifierJWKS   string
	F5VerifierPins   string

	// DeviceDigestRequired refuses a wallet passkey ceremony for a device
	// sign-in (RFC 8628) whose challenge does not commit to the card's
	// fields (oidc/device_display.go). Off until the wallet that sends it is
	// in both stores; a wallet that sends one is always checked.
	DeviceDigestRequired bool
	// DeviceClients are the clients that may start a device sign-in,
	// comma-separated. Only Privasys's CLI does.
	DeviceClients string

	// Attribute marketplace: the IdP mints disclosure vouchers by calling the
	// management-service, which resolves the attribute registry and reserves
	// the RP's credits on the ledger (keeping ledger access solely in mgmt).
	MgmtURL      string // management-service base URL for the reserve endpoint
	IdpMgmtToken string // static bearer for the internal reserve endpoint

	// SpendTokenTTLHours bounds a spend token's lifetime (acting-subject
	// plan v2). A token never outlives the consent session behind it.
	SpendTokenTTLHours int
	// MgmtDevURL / MgmtDevToken: the DEV platform's management service,
	// asked for an app the production one does not know (one IdP serves
	// both environments; a spend token names an app of either).
	MgmtDevURL   string
	MgmtDevToken string
	// AccountAPIBase is the management-service origin privasys.id/account
	// calls for balance, spend and top-up (the platform's public API).
	AccountAPIBase string
}

// ListenAddr returns the formatted listen address.
func (c *Config) ListenAddr() string {
	return fmt.Sprintf(":%d", c.Port)
}

// Load reads configuration from environment variables.
func Load() *Config {
	port := envInt("IDP_PORT", 8091)
	issuerURL := envStr("IDP_ISSUER_URL", "https://privasys.id")

	rpID := envStr("IDP_RP_ID", "privasys.id")
	rpOrigins := strings.Split(envStr("IDP_RP_ORIGINS", issuerURL), ",")

	// VAULT_TOKEN is injected by enclave-os-virtual as a runtime secret
	// (not measured into attestation). Fall back to it for admin auth.
	adminToken := envStr("IDP_ADMIN_TOKEN", "")
	if adminToken == "" {
		adminToken = envStr("VAULT_TOKEN", "")
	}

	return &Config{
		Port:           port,
		IssuerURL:      issuerURL,
		RPID:           rpID,
		RPOrigins:      rpOrigins,
		SigningKeyPath: envStr("IDP_SIGNING_KEY_FILE", "/data/signing-key.pem"),
		DBPath:         envStr("IDP_DB_PATH", "/data/idp.db"),

		DerivationRootPath:     envStr("IDP_DERIVATION_ROOT_FILE", "/data/derivation-root.key"),
		DerivationRootRequired: envStr("IDP_DERIVATION_ROOT_REQUIRED", "") == "true",
		SubjectRootPath:        envStr("IDP_SUBJECT_ROOT_FILE", "/data/subject-root.key"),
		SubjectRootRequired:    envStr("IDP_SUBJECT_ROOT_REQUIRED", "") == "true",
		OwnerBindingClients:    envStr("IDP_OWNER_BINDING_CLIENTS", ""),
		OtherTokenKeysPath:     envStr("IDP_OTHER_TOKEN_KEYS_FILE", ""),

		VoucherKeyPath:      envStr("IDP_VOUCHER_KEY_FILE", ""),
		VoucherKeyFirst:     envStr("IDP_VOUCHER_KEY_FIRST", "") == "true",
		FrameKeys:           envStr("IDP_FRAME_KEYS", "off"),
		FrameKeysLegacyDate: envStr("IDP_FRAME_KEYS_LEGACY_UNTIL", ""),

		AdminToken:     adminToken,
		BrokerURL:      envStr("IDP_BROKER_URL", "https://relay.privasys.org"),
		BootstrapAdmin: envStr("IDP_BOOTSTRAP_ADMIN", ""),

		GitHubClientID:        envStr("IDP_GITHUB_CLIENT_ID", ""),
		GitHubClientSecret:    envStr("IDP_GITHUB_CLIENT_SECRET", ""),
		GoogleClientID:        envStr("IDP_GOOGLE_CLIENT_ID", ""),
		GoogleClientSecret:    envStr("IDP_GOOGLE_CLIENT_SECRET", ""),
		MicrosoftClientID:     envStr("IDP_MICROSOFT_CLIENT_ID", ""),
		MicrosoftClientSecret: envStr("IDP_MICROSOFT_CLIENT_SECRET", ""),
		LinkedInClientID:      envStr("IDP_LINKEDIN_CLIENT_ID", ""),
		LinkedInClientSecret:  envStr("IDP_LINKEDIN_CLIENT_SECRET", ""),

		AzureTenantID:     envStr("IDP_AZURE_TENANT_ID", ""),
		AzureClientID:     envStr("IDP_AZURE_CLIENT_ID", ""),
		AzureClientSecret: envStr("IDP_AZURE_CLIENT_SECRET", ""),
		MailSender:        envStr("IDP_MAIL_SENDER", "no-reply@privasys.org"),
		SupportEmail:      envStr("IDP_SUPPORT_EMAIL", "support@privasys.org"),

		WIASigningKeyPath:  envStr("IDP_WIA_SIGNING_KEY_FILE", "/data/wia-signing-key.pem"),
		WIAAttestationMode: envStr("IDP_WIA_ATTESTATION_MODE", "strict"),
		WIAStrictPlatforms: envStr("IDP_WIA_STRICT_PLATFORMS", ""),
		WIATTLHours:        envInt("IDP_WIA_TTL_HOURS", 48),
		AppleTeamID:        envStr("IDP_APPLE_TEAM_ID", ""),
		AppleBundleID:      envStr("IDP_APPLE_BUNDLE_ID", ""),
		AppleAppAttestRoot: envPEM("IDP_APPLE_APPATTEST_ROOT"),
		AndroidAllowTEE:    envStr("IDP_WIA_ANDROID_ALLOW_TEE", "true") == "true",

		AttributeVerifierJWKS: envStr("IDP_ATTRIBUTE_VERIFIER_JWKS", ""),

		F5VerifierIssuer: envStr("IDP_F5_VERIFIER_ISSUER", ""),
		F5VerifierJWKS:   envStr("IDP_F5_VERIFIER_JWKS", ""),
		F5VerifierPins:   envStr("IDP_F5_VERIFIER_PINS", ""),

		DeviceDigestRequired: envStr("IDP_DEVICE_DIGEST_REQUIRED", "false") == "true",
		DeviceClients:        envStr("IDP_DEVICE_CLIENTS", "privasys-cli"),

		MgmtURL:      envStr("IDP_MGMT_URL", ""),
		IdpMgmtToken: envStr("IDP_MGMT_TOKEN", ""),

		SpendTokenTTLHours: envInt("IDP_SPEND_TOKEN_TTL_HOURS", 24),
		MgmtDevURL:         envStr("IDP_MGMT_DEV_URL", ""),
		MgmtDevToken:       envStr("IDP_MGMT_DEV_TOKEN", ""),
		AccountAPIBase:     envStr("IDP_ACCOUNT_API_BASE", "https://api.developer.privasys.org"),
	}
}

// envPEM reads a PEM trust root from an env var that is either an inline PEM
// block or a path to a PEM file. Empty when unset.
func envPEM(key string) string {
	v := os.Getenv(key)
	if v == "" {
		return ""
	}
	if strings.Contains(v, "-----BEGIN") {
		return v
	}
	if data, err := os.ReadFile(v); err == nil {
		return string(data)
	}
	return v
}

func envStr(key, defaultVal string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return defaultVal
}

func envInt(key string, defaultVal int) int {
	if v := os.Getenv(key); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return defaultVal
}
