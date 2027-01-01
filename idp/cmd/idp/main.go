// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

// Privasys IdP — OIDC authorization server backed by FIDO2 authentication.
//
// This is the bridge between Privasys ID and the developer platform.
// Users authenticate via hardware-bound FIDO2 keys in the app, and
// the IdP issues standard OIDC tokens that downstream platform
// services (and any other OIDC client) can consume.
//
// Endpoints:
//
//	GET  /.well-known/openid-configuration  — OIDC discovery
//	GET  /jwks                               — JSON Web Key Set
//	GET  /authorize                          — Authorization request (shows QR / triggers push)
//	POST /device_authorization               — Device Authorization Grant (RFC 8628; CLI / agent auth)
//	POST /token                              — Token exchange (code / device_code / refresh / jwt-bearer)
//	GET  /userinfo                           — User profile (consented claims)
//	POST /fido2/register/begin               — Start FIDO2 registration
//	POST /fido2/register/complete            — Complete FIDO2 registration
//	POST /fido2/authenticate/begin           — Start FIDO2 authentication
//	POST /fido2/authenticate/complete        — Complete FIDO2 authentication
//	POST /clients                            — Register OIDC client (admin)
//	GET  /healthz                            — Health check
package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Privasys/idp/internal/accountdeletion"
	"github.com/Privasys/idp/internal/accountfp"
	"github.com/Privasys/idp/internal/admin"
	"github.com/Privasys/idp/internal/adminauth"
	"github.com/Privasys/idp/internal/appmessages"
	"github.com/Privasys/idp/internal/apps"
	"github.com/Privasys/idp/internal/attributes"
	"github.com/Privasys/idp/internal/capasks"
	"github.com/Privasys/idp/internal/clients"
	"github.com/Privasys/idp/internal/config"
	"github.com/Privasys/idp/internal/exportrole"
	"github.com/Privasys/idp/internal/f5/holders"
	"github.com/Privasys/idp/internal/f5/present"
	"github.com/Privasys/idp/internal/federation"
	"github.com/Privasys/idp/internal/fido2"
	"github.com/Privasys/idp/internal/framekey"
	"github.com/Privasys/idp/internal/grantrecord"
	"github.com/Privasys/idp/internal/notifymute"
	"github.com/Privasys/idp/internal/oidc"
	"github.com/Privasys/idp/internal/ownerbinding"
	"github.com/Privasys/idp/internal/push"
	"github.com/Privasys/idp/internal/recovery"
	"github.com/Privasys/idp/internal/sessions"
	"github.com/Privasys/idp/internal/signinpush"
	"github.com/Privasys/idp/internal/social"
	"github.com/Privasys/idp/internal/spend"
	"github.com/Privasys/idp/internal/store"
	"github.com/Privasys/idp/internal/support"
	"github.com/Privasys/idp/internal/tokens"
	"github.com/Privasys/idp/internal/vault"
	"github.com/Privasys/idp/internal/voucher"
	"github.com/Privasys/idp/internal/wia"
)

// router is what routes are added to: the server's mux, or a test's list.
type router interface {
	HandleFunc(pattern string, handler func(http.ResponseWriter, *http.Request))
}

// accountRoutes is what the routes of a person's own account are made of.
type accountRoutes struct {
	recovery  *recovery.Handler
	deletion  *accountdeletion.Service
	mutes     *notifymute.Service
	messages  *appmessages.Store
	asks      *capasks.Store
	forms     *fido2.AppForms
	approvals *fido2.Approvals
	removeApp *apps.Remover
}

// registerAccountRoutes adds the routes of a person's own account: recovery,
// guardians, devices, deletion and what waits in their wallet. Every route
// that takes their wallet session belongs here or with the export role's:
// TestTheBearerOfEveryAccountRoute names the bearers of each.
func registerAccountRoutes(mux router, a accountRoutes) {
	wallet, either := a.recovery.WalletSession, a.recovery.WalletSessionOrPlatformToken
	mux.HandleFunc("GET /account-deletion", a.deletion.HandleGet)
	mux.HandleFunc("POST /account-deletion", a.deletion.HandleConfirm)
	mux.HandleFunc("DELETE /account-deletion", a.deletion.HandleCancel)
	mux.HandleFunc("GET /account-deletion/check", a.deletion.HandleCheck)
	mux.HandleFunc("POST /account-deletion/request", a.deletion.HandleRequest)
	mux.HandleFunc("GET /account-deletion/request/{id}", a.deletion.HandleRequestStatus)
	mux.HandleFunc("POST /account-deletion/identity", a.deletion.HandleIdentity)
	mux.HandleFunc("GET /account-deletion/tombstone", a.deletion.HandleTombstone)

	// Recovery phrase (BIP39) endpoints — preferred names.
	mux.HandleFunc("POST /recovery/phrase/regenerate", recovery.LogChange(a.recovery.HandleRegeneratePhrase))
	mux.HandleFunc("POST /recovery/phrase/register", recovery.LogChange(a.recovery.HandleRegisterPhraseHash))
	mux.HandleFunc("GET /recovery/phrase/status", a.recovery.HandlePhraseStatus)
	mux.HandleFunc("DELETE /recovery/phrase", recovery.LogChange(a.recovery.HandleDeleteRecoveryCodes))
	// Legacy code endpoint aliases (back-compat for older wallet builds).
	mux.HandleFunc("POST /recovery/codes", recovery.LogChange(a.recovery.HandleRegeneratePhrase))
	mux.HandleFunc("GET /recovery/codes", a.recovery.HandlePhraseStatus)
	mux.HandleFunc("DELETE /recovery/codes", recovery.LogChange(a.recovery.HandleDeleteRecoveryCodes))
	// Sovereign backup blob: opaque, client-side-encrypted wallet root
	// secrets, wrapped under recovery-phrase-derived material.
	mux.HandleFunc("PUT /recovery/backup", a.recovery.HandlePutBackup)
	mux.HandleFunc("GET /recovery/backup", a.recovery.HandleGetBackup)
	// Where the holder's standing capabilities are, encrypted under a key the
	// wallet derives from its data root. See internal/recovery/grants_index.go.
	mux.HandleFunc("PUT /recovery/grants-index", a.recovery.HandlePutGrantsIndex)
	mux.HandleFunc("GET /recovery/grants-index", a.recovery.HandleGetGrantsIndex)
	// The capability requests relayed to this holder and still open, and the
	// wallet's "decided" once the holder has answered one.
	// A holder silencing one app, or hearing from it again. Under /wallet/
	// because the front proxy already forwards that prefix.
	mux.HandleFunc("PUT /wallet/notify-mutes/{app_id}", a.mutes.HandleMute(wallet))
	mux.HandleFunc("DELETE /wallet/notify-mutes/{app_id}", a.mutes.HandleUnmute(wallet))
	// App messages still waiting on this holder, and the wallet's "opened".
	mux.HandleFunc("GET /wallet/app-messages", appmessages.HandleList(a.messages, either))
	mux.HandleFunc("DELETE /wallet/app-messages/{id}", appmessages.HandleDismiss(a.messages, either))
	// Answering an app form: begin binds a passkey login to one form and one
	// action; answer verifies it, takes the form, and signs the answer token
	// the wallet carries to the app (internal/fido2/app_form.go).
	mux.HandleFunc("POST /wallet/app-forms/{id}/begin", a.forms.HandleBegin)
	mux.HandleFunc("POST /wallet/app-forms/{id}/answer", a.forms.HandleAnswer)
	mux.HandleFunc("POST /wallet/approvals/{id}/begin", a.approvals.HandleBegin)
	mux.HandleFunc("POST /wallet/approvals/{id}/answer", a.approvals.HandleAnswer)
	// The holder removing an app: its relationship row, the sessions of the
	// client that stands for it, its spend consent and its open asks all go,
	// and with them the app's only way back to the person (internal/apps).
	mux.HandleFunc("DELETE /wallet/apps/{app_id}", apps.HandleRemove(a.removeApp, wallet))
	mux.HandleFunc("GET /capability-requests/pending",
		capasks.HandleList(a.asks, either))
	mux.HandleFunc("DELETE /capability-requests/pending/{nonce}",
		capasks.HandleDismiss(a.asks, either))
	mux.HandleFunc("POST /recovery/begin", a.recovery.HandleBeginRecovery)
	mux.HandleFunc("GET /recovery/status", a.recovery.HandleRecoveryStatus)
	mux.HandleFunc("POST /recovery/complete", a.recovery.HandleCompleteRecovery)
	// Per-identity recovery: each identity proves ownership with its own key,
	// derived on the wallet, so a recovery never names a set of identities.
	mux.HandleFunc("PUT /recovery/identity-key", recovery.LogChange(a.recovery.HandleSetIdentityKey))
	mux.HandleFunc("POST /recovery/identity/begin", a.recovery.HandleBeginIdentityRecovery)
	mux.HandleFunc("PUT /recovery/identity-index", a.recovery.HandlePutIdentityIndex)
	mux.HandleFunc("GET /recovery/identity-index", a.recovery.HandleGetIdentityIndex)
	// A pinned holder's record, for the caller that puts it on the vaults.
	mux.HandleFunc("PUT /recovery/holder-record", a.recovery.HandlePutHolderRecord)
	mux.HandleFunc("GET /recovery/holder-record", a.recovery.HandleGetHolderRecord)
	mux.HandleFunc("GET /guardians", a.recovery.HandleListGuardians)
	mux.HandleFunc("POST /guardians/invite", recovery.LogChange(a.recovery.HandleInviteGuardianByEmail))
	mux.HandleFunc("GET /guardians/invite", a.recovery.HandleGuardianInvitePage)
	mux.HandleFunc("POST /guardians/add", recovery.LogChange(a.recovery.HandleAddGuardianByQR))
	mux.HandleFunc("POST /guardians/accept-invite", recovery.LogChange(a.recovery.HandleAcceptGuardianInviteByToken))
	mux.HandleFunc("DELETE /guardians", recovery.LogChange(a.recovery.HandleRemoveGuardian))
	mux.HandleFunc("POST /guardians/respond", recovery.LogChange(a.recovery.HandleRespondToGuardianInvite))
	mux.HandleFunc("POST /guardians/approve", recovery.LogChange(a.recovery.HandleApproveRecovery))
	mux.HandleFunc("GET /guardians/invites", a.recovery.HandleListPendingGuardianInvites)
	mux.HandleFunc("GET /guardians/recovery-requests", a.recovery.HandleListRecoveryRequests)
	mux.HandleFunc("GET /guardians/qr", a.recovery.HandleGetGuardianQR)
	mux.HandleFunc("POST /push-token", a.recovery.HandleRegisterPushToken)
	mux.HandleFunc("POST /push-token/bind", a.recovery.HandleBindPushToken)
	// A phone drops the registrations of identities it no longer holds.
	a.recovery.RegisterPushPruneRoutes(mux)
	// A notification answered on one phone leaves the holder's other phones.
	mux.HandleFunc("POST /push/dismiss", a.recovery.HandleDismissNotification)
	mux.HandleFunc("GET /devices", a.recovery.HandleListDevices)
	mux.HandleFunc("DELETE /devices", recovery.LogChange(a.recovery.HandleRevokeDevice))
	// Several phones of one holder: adding one (pairing slot, enrolment ticket,
	// per-identity enrolment), removing one, and passing updates between them.
	// See internal/recovery/devices.go.
	mux.HandleFunc("POST /devices/enrol-ticket", recovery.LogChange(a.recovery.HandleEnrolTicket))
	mux.HandleFunc("POST /devices/enrol", recovery.LogChange(a.recovery.HandleRedeemEnrolTicket))
	mux.HandleFunc("POST /devices/revoke", recovery.LogChange(a.recovery.HandleRevokePhone))
	mux.HandleFunc("POST /devices/pair", a.recovery.HandleOpenPairing)
	mux.HandleFunc("PUT /devices/pair/{slot}", a.recovery.HandleFillPairing)
	mux.HandleFunc("GET /devices/pair/{slot}", a.recovery.HandleReadPairing)
	mux.HandleFunc("GET /devices/pair/{slot}/key", a.recovery.HandlePairingKey)
	mux.HandleFunc("POST /devices/invite", recovery.LogChange(a.recovery.HandleOpenInvite))
	mux.HandleFunc("PUT /devices/invite/{invite}", a.recovery.HandleFillInvite)
	mux.HandleFunc("GET /devices/invite/{invite}", a.recovery.HandleReadInvite)
	mux.HandleFunc("DELETE /devices/invite/{invite}", a.recovery.HandleCloseInvite)
	mux.HandleFunc("POST /devices/relay", a.recovery.HandlePostRelay)
	mux.HandleFunc("GET /devices/relay", a.recovery.HandleGetRelay)
	mux.HandleFunc("POST /recovery/identity/enrol", recovery.LogChange(a.recovery.HandleEnrolIdentity))
	mux.HandleFunc("POST /recovery/identity/revoke-device", a.recovery.HandleRevokeIdentityDevice)
}

// registerExportRoleRoutes adds the export role's routes. Kept apart so a test
// registers them on a mux: patterns that overlap make ServeMux panic at start.
func registerExportRoleRoutes(mux router, routes *exportrole.Handlers, card *fido2.RoleGrants) {
	mux.HandleFunc("GET /app-roles/{app}/exporters", routes.List)
	mux.HandleFunc("POST /app-roles/{app}/exporters", routes.Start)
	mux.HandleFunc("DELETE /app-roles/{app}/exporters/{user}", routes.Remove)
	mux.HandleFunc("GET /app-roles/{app}/grants/{id}", routes.Status)
	mux.HandleFunc("POST /app-roles/{app}/fingerprints", routes.Fingerprints)
	mux.HandleFunc("GET /wallet/role-grants/pending", card.HandlePending)
	mux.HandleFunc("POST /wallet/role-grants/{id}/begin", card.HandleBegin)
	mux.HandleFunc("POST /wallet/role-grants/{id}/answer", card.HandleAnswer)
}

// platformPerson accepts a person's own platform sign-in only: an access token
// for a platform audience whose session is live. A service account's token has
// no session, and a wallet session names no platform, so both are refused.
func platformPerson(issuer *tokens.Issuer, sess *sessions.Store) exportrole.Person {
	return func(w http.ResponseWriter, r *http.Request) (string, string, bool) {
		refuse := func(msg string) (string, string, bool) {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"` + msg + `"}`))
			return "", "", false
		}
		auth := r.Header.Get("Authorization")
		if !strings.HasPrefix(auth, "Bearer ") || strings.HasPrefix(auth, "Bearer wallet:") {
			return refuse("sign in to the platform")
		}
		claims, err := issuer.VerifyAccessTokenFor(auth[7:], tokens.IsPlatformAudience)
		if err != nil {
			return refuse("sign in to the platform")
		}
		sub, _ := claims["sub"].(string)
		aud, _ := claims["aud"].(string)
		sid, _ := claims["sid"].(string)
		if owner, live := sess.ActiveAccount(sid); sub == "" || aud == "" || sid == "" || !live || owner != sub {
			return refuse("a person's own sign-in is required")
		}
		return sub, aud, true
	}
}

func main() {
	cfg := config.Load()
	log.Printf("privasys-idp starting on :%d (issuer: %s)", cfg.Port, cfg.IssuerURL)

	// Nobody is the operator without a token, so there is no start without one.
	if err := adminauth.CheckToken(cfg.AdminToken); err != nil {
		log.Fatalf("IDP_ADMIN_TOKEN: %v", err)
	}

	// Open database.
	db, err := store.Open(cfg.DBPath)
	if err != nil {
		log.Fatalf("failed to open database: %v", err)
	}
	defer db.Close()

	// Token issuer (ES256).
	issuer, err := tokens.NewIssuer(cfg.SigningKeyPath, cfg.IssuerURL)
	if err != nil {
		log.Fatalf("failed to create token issuer: %v", err)
	}
	// What the per-app subjects and the other derived secrets come from: a
	// root of its own, so that the token key can be replaced. Before anything
	// is derived.
	if cfg.DerivationRootPath != "" {
		source, err := issuer.UseDerivationRoot(cfg.DerivationRootPath, cfg.DerivationRootRequired, db)
		if err != nil {
			log.Fatalf("%v", err)
		}
		log.Printf("derivation root %s (%s)", source, cfg.DerivationRootPath)
	}
	// The subject root: the subjects of every client given its own sector
	// from now on (tokens/subject_root.go). Never created here.
	if cfg.SubjectRootPath != "" {
		wia, err := tokens.KeyScalarOf(cfg.WIASigningKeyPath)
		if err != nil {
			log.Fatalf("subject root: read the WIA key to compare: %v", err)
		}
		source, err := issuer.UseSubjectRoot(cfg.SubjectRootPath, cfg.SubjectRootRequired, db, wia)
		if err != nil {
			log.Fatalf("%v", err)
		}
		if source == tokens.SubjectRootAbsent {
			log.Printf("subject root absent (%s): no client can be given its own subjects", cfg.SubjectRootPath)
		} else {
			log.Printf("subject root %s (%s)", source, cfg.SubjectRootPath)
		}
	}
	// The key of sealed-session vouchers, beside the token key and never in
	// its place.
	if cfg.VoucherKeyPath != "" {
		kid, err := issuer.UseVoucherKey(cfg.VoucherKeyPath, cfg.VoucherKeyFirst)
		if err != nil {
			log.Fatalf("%v", err)
		}
		log.Printf("voucher key %s published (first=%t)", kid, cfg.VoucherKeyFirst)
	}
	// Token keys published and accepted beside the current one, while the
	// token key is being replaced.
	if cfg.OtherTokenKeysPath != "" {
		kids, err := issuer.UseOtherTokenKeys(cfg.OtherTokenKeysPath)
		if err != nil {
			log.Fatalf("%v", err)
		}
		log.Printf("other token keys published: %v", kids)
	}
	frameVerifier := framekey.New(cfg.IssuerURL, issuer.DeriveSecret("frame-nonce/v1"))
	frameKeys, err := oidc.NewFrameKeys(frameVerifier, cfg.FrameKeys, cfg.FrameKeysLegacyDate)
	if err != nil {
		log.Fatalf("%v", err)
	}
	log.Printf("frame keys: %s, older sign-ins may add one until %s", frameKeys.Mode, frameKeys.LegacyUntil.Format(time.DateOnly))
	// Per-sector subjects: a client outside the shared sector sees its own
	// subject for each person (internal/tokens/subject.go). One-way: the IdP
	// keeps no map back; a token's account comes from the session it names.

	// The Attribute Verifier's pinned keys: its disclosures decide
	// email_verified on the wallet path.
	if err := tokens.SetAttributeVerifierJWKS(cfg.AttributeVerifierJWKS); err != nil {
		log.Fatalf("attribute verifier keys: %v", err)
	}

	// Wallet-provider signing key — a DISTINCT key that signs Wallet Instance
	// Attestations, verified via /wallet-provider/jwks (provisioned into the
	// verifier enclave like the CSCA anchors). Kept separate from the OIDC key so
	// WIA lifetime/rotation is independent. See attribute-billing-plan §3.
	walletIssuer, err := tokens.NewIssuer(cfg.WIASigningKeyPath, cfg.IssuerURL+"/wallet-provider")
	if err != nil {
		log.Fatalf("failed to create wallet-provider issuer: %v", err)
	}

	// Client registry.
	clientReg := clients.NewRegistry(db)
	clientReg.SetSubjectRootLoaded(issuer.SubjectRootLoaded())

	// Ensure the Privasys CLI public client exists (PKCE, no secret). The
	// device-authorization flow (RFC 8628) is keyed on this client; it has no
	// usable redirect (the device flow delivers codes by polling), so the
	// registered URI is only the verification landing page.
	// The CLI only needs enough identity to own apps and show who is signed in
	// (email + name); it does not need given_name/family_name/nickname/locale.
	// The required-attributes whitelist narrows what the wallet is asked for,
	// regardless of the scope the CLI requests.
	if _, err := clientReg.RegisterWithID("privasys-cli", "Privasys CLI",
		[]string{cfg.IssuerURL + "/device"}, "", []string{"email", "name"}); err != nil {
		log.Printf("warning: failed to ensure privasys-cli client: %v", err)
	}
	// The usage-insights sign-in (clients/insights.go, oidc/signin.go).
	if err := clientReg.EnsureInsightsClient(); err != nil {
		log.Printf("warning: failed to ensure %s client: %v", clients.InsightsClientID, err)
	}

	// FIDO2 handler.
	fido2Handler, err := fido2.NewHandler(fido2.Config{
		RPID:          cfg.RPID,
		RPDisplayName: "Privasys",
		RPOrigins:     cfg.RPOrigins,
		DB:            db,
	})
	if err != nil {
		log.Fatalf("failed to create FIDO2 handler: %v", err)
	}

	// Authorization code store.
	codeStore := oidc.NewCodeStore()

	// Session store (maps browser session → authenticated user).
	sessionStore := oidc.NewSessionStore()

	// Device authorization store (RFC 8628) — backs the CLI and agent flows.
	deviceStore := oidc.NewDeviceStore()

	// Unified sessions table (per-(user, app, device) row backing every
	// issued JWT — the wallet uses sid as the revocation handle).
	sessionsStore, err := sessions.New(db)
	if err != nil {
		log.Fatalf("failed to open sessions store: %v", err)
	}
	sessionsStore.SetWalletSessionResolver(fido2Handler.WalletSessionResolver())
	// New accounts per caller address and hour (IDP_NEW_ACCOUNTS_PER_HOUR; 0 or
	// unset: fido2.DefaultNewAccountsPerHour).
	newAccountsPerHour, _ := strconv.Atoi(os.Getenv("IDP_NEW_ACCOUNTS_PER_HOUR"))
	fido2Handler.SetNewAccountLimit(newAccountsPerHour)
	fido2Handler.SetSignInClientResolver(func(sessionID string) string {
		if s, ok := sessionStore.Get(sessionID); ok {
			return s.ClientID
		}
		// A new approval for a session names that session.
		return sessionsStore.ActiveClient(sessionID)
	})
	// A device sign-in's passkey challenge commits to what the wallet's card
	// shows (oidc/device_display.go).
	fido2Handler.SetDeviceDigest(sessionStore.DeviceDigestOf, cfg.DeviceDigestRequired)
	oidc.SetDeviceClients(cfg.DeviceClients)
	if !cfg.DeviceDigestRequired {
		log.Printf("WARNING: device sign-ins: a wallet that sends no display digest is still accepted (IDP_DEVICE_DIGEST_REQUIRED off)")
	}
	sessionsStore.SetSectorResolver(clientReg.SectorOf)
	sessionsStore.SetAppsResolver(clientReg.AppIDsOf)
	// A voucher's statement names the page that opened the session: one its
	// client registered, or the identity provider's own.
	sessionsStore.SetOriginResolver(func(clientID, origin string) (string, bool) {
		norm := clients.NormaliseOrigin(origin)
		if norm == "" {
			return "", false
		}
		if norm == clients.NormaliseOrigin(cfg.IssuerURL) {
			return norm, true
		}
		c, err := clientReg.Get(clientID)
		return norm, err == nil && c.AcceptsOrigin(norm)
	})
	sessionsStore.SetClientNameResolver(func(clientID string) string {
		client, err := clientReg.Get(clientID)
		if err != nil {
			return ""
		}
		return client.ClientName
	})
	sessionsStore.SetAppSubjectResolver(func(appID, toolClientID string) (string, string, string, error) {
		id := clients.NormaliseAppID(appID)
		if id == "" {
			return "", "", "", errors.New("app_id is not an app id")
		}
		sector, holder, err := clientReg.AppSubjectSector(id, toolClientID)
		return id, sector, holder, err
	})
	sessionsStore.SetToolAppResolver(func(clientID, appID string) (string, string, bool, error) {
		if !clientReg.AnyAppAudience(clientID) {
			return "", "", false, nil
		}
		if strings.TrimSpace(appID) == "" {
			return "", "", true, nil
		}
		sector, holder, err := clientReg.AppSubjectSector(appID, clientID)
		return sector, holder, true, err
	})
	sessionsStore.SetPasskeysResolver(fido2Handler.UserKeys)
	issuer.SetAccountResolver(sessionsStore.ActiveAccount)
	// Relationship rows for every live (account, client) pair that predates
	// them (internal/sessions/holders.go); idempotent.
	if n, err := sessionsStore.BackfillHolders(func(userID, clientID string) string {
		return issuer.SubjectFor(userID, clientReg.SectorOf(clientID))
	}); err != nil {
		log.Printf("sessions: backfill holders: %v", err)
	} else if n > 0 {
		log.Printf("sessions: %d relationship row(s) backfilled", n)
	}
	fido2Handler.SetSubjectResolver(func(userID, clientID string) string {
		return issuer.SubjectFor(userID, clientReg.SectorOf(clientID))
	})

	// Wallet Instance Attestation: attest the wallet's hardware holder key
	// (Android Keystore key attestation / iOS App Attest) and issue a
	// holder-bound WIA the verifier enclave requires for free identity checks.
	wiaPolicy := wia.AttestPolicy{
		Mode:            cfg.WIAAttestationMode,
		AppleTeamID:     cfg.AppleTeamID,
		AppleBundleID:   cfg.AppleBundleID,
		AppleRootPEM:    cfg.AppleAppAttestRoot,
		AndroidAllowTEE: cfg.AndroidAllowTEE,
	}
	for _, pl := range strings.Split(cfg.WIAStrictPlatforms, ",") {
		switch pl = strings.TrimSpace(pl); pl {
		case "":
		case "ios", "android":
			wiaPolicy.StrictPlatforms = append(wiaPolicy.StrictPlatforms, pl)
		default:
			log.Printf("WARNING: wia: IDP_WIA_STRICT_PLATFORMS names an unknown platform %q, ignored", pl)
		}
	}
	// Google's attestation status list, for strict Android checks and for the
	// shadow verdicts in soft mode. Refreshed hourly; past its maximum age every
	// strict Android check fails closed.
	googleStatus := &wia.GoogleStatus{Client: &http.Client{Timeout: 30 * time.Second}}
	wiaPolicy.Revoked = googleStatus
	go func() {
		refresh := func() {
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			if err := googleStatus.Refresh(ctx); err != nil {
				log.Printf("wia: Google attestation status list: %v", err)
			}
			if age, ok := googleStatus.Age(); !ok || age > wia.StatusAlertAge {
				log.Printf("WARNING: wia: no recent copy of Google's attestation status list (age %s): strict Android checks fail past %s", age.Round(time.Minute), wia.StatusMaxAge)
			}
		}
		refresh()
		for range time.Tick(time.Hour) {
			refresh()
		}
	}()
	var wiaShadow *wia.Shadow
	switch {
	case !wiaPolicy.Strict():
		wiaShadow = wia.NewShadow()
		go wiaShadow.Run(context.Background(), time.Hour)
		log.Printf("WARNING: wia: device attestation is soft (IDP_WIA_ATTESTATION_MODE=soft) except for %v: other devices are not verified to the platform roots and get level %q", wiaPolicy.StrictPlatforms, wia.LevelUnverified)
	case len(wiaPolicy.MissingForStrict()) > 0:
		log.Printf("WARNING: wia: device attestation is strict and lacks %v: devices that need them are refused", wiaPolicy.MissingForStrict())
	default:
		log.Printf("wia: device attestation is strict")
	}
	wiaKeys, err := wia.NewAttestedKeys(db.DB)
	if err != nil {
		log.Fatalf("wia: attested keys: %v", err)
	}
	appAttestKeys, err := wia.NewAppAttestKeys(db.DB)
	if err != nil {
		log.Fatalf("wia: app attest keys: %v", err)
	}
	wiaHandler := wia.New(wia.Config{
		Issuer:        walletIssuer,
		Resolver:      fido2Handler.WalletSessionResolver(),
		Policy:        wiaPolicy,
		TTL:           time.Duration(cfg.WIATTLHours) * time.Hour,
		Shadow:        wiaShadow,
		AttestedKeys:  wiaKeys,
		AppAttestKeys: appAttestKeys,
	})

	// Disclosure-voucher minter: at attribute-request time the IdP reserves the
	// relying party's credits via the management-service and signs a voucher the
	// wallet carries to the issuing enclave. No mgmt config → disabled (the IdP
	// runs without the attribute marketplace).
	voucherMinter := voucher.NewMinter(issuer, cfg.MgmtURL, cfg.IdpMgmtToken)
	if voucherMinter.Enabled() {
		log.Printf("attribute marketplace: voucher minting enabled via %s", cfg.MgmtURL)
	}

	mux := http.NewServeMux()

	// OIDC discovery (OpenID Connect + RFC 8414).
	discoveryHandler := oidc.HandleDiscovery(cfg.IssuerURL)
	mux.HandleFunc("GET /.well-known/openid-configuration", discoveryHandler)
	mux.HandleFunc("GET /.well-known/oauth-authorization-server", discoveryHandler)
	mux.HandleFunc("GET /jwks", issuer.HandleJWKS)

	// Authorization endpoint. The step-up arm lets a request carrying a
	// session_hint push the delta of a widened attribute set to the holder's
	// wallet instead of forcing a full QR ceremony.
	oidc.SetClientOriginEnforcement(os.Getenv("IDP_ENFORCE_CLIENT_ORIGINS") == "true")
	// Extra platform audiences (comma-separated), e.g. the test
	// environment's, so its roles live in their own namespace.
	tokens.SetPlatformAudiences(strings.Split(os.Getenv("IDP_PLATFORM_AUDIENCES"), ","))
	log.Printf("platform audiences: %v", tokens.PlatformAudiences())
	// Which domains belong to each extra platform ("audience=domain", comma-
	// separated), served so a wallet picks a key's audience by the host it calls.
	tokens.SetPlatformDomains(strings.Split(os.Getenv("IDP_PLATFORM_DOMAINS"), ","))
	log.Printf("platforms: %+v", tokens.Platforms())
	mux.HandleFunc("GET /wallet/platforms", tokens.HandlePlatforms)
	// The sign-in frame asks whether a page is one of a client's own before
	// it gives that page a stored session.
	mux.HandleFunc("GET /session/client-origin", oidc.HandleClientOrigin(clientReg, cfg.IssuerURL))
	mux.HandleFunc("GET /authorize", oidc.HandleAuthorize(clientReg, sessionStore, cfg.IssuerURL, voucherMinter,
		&oidc.AttributeStepUp{
			Issuer:        issuer,
			WalletSession: fido2Handler.OwnWalletSessionResolver(),
			Sessions:      sessionsStore,
			Push:          fido2Handler.AttributeApprovalPusher(),
		}))

	// Device authorization endpoint (RFC 8628) — CLI / agent auth backbone.
	mux.HandleFunc("POST /device_authorization", oidc.HandleDeviceAuthorization(clientReg, sessionStore, deviceStore, cfg.IssuerURL, voucherMinter))

	// Verification page (privasys.id/device) + its JSON endpoints: consent
	// lookup, approve (Bearer user token from the page's SDK login) and deny.
	mux.HandleFunc("GET /device", oidc.HandleDevicePage())
	// The usage-insights sign-in's hosted page and its two cookie-bound
	// reads (oidc/signin.go).
	mux.HandleFunc("GET /signin", oidc.HandleSignInPage(clientReg, sessionStore, cfg.IssuerURL))
	mux.HandleFunc("GET /signin/session", oidc.HandleSignInSession(sessionStore, cfg.IssuerURL))
	mux.HandleFunc("GET /signin/status", oidc.HandleSignInStatus(sessionStore))
	mux.HandleFunc("GET /device/lookup", oidc.HandleDeviceLookup(deviceStore, sessionStore))
	mux.HandleFunc("POST /device/approve", oidc.HandleDeviceApprove(issuer, deviceStore, sessionStore, codeStore))
	mux.HandleFunc("POST /device/deny", oidc.HandleDeviceDeny(deviceStore))

	// Token endpoint.
	mux.HandleFunc("POST /token", oidc.HandleToken(clientReg, codeStore, deviceStore, sessionStore, issuer, db, sessionsStore, frameKeys))

	// Ends one browser's sign-in: its refresh token, nothing shared.
	mux.HandleFunc("POST "+oidc.RevokeTokenPath, oidc.HandleRevokeToken(clientReg, db))

	// Unified session management (revoke, list).
	mux.HandleFunc("GET /sessions/me", sessionsStore.HandleListMine(issuer))
	mux.HandleFunc("POST /sessions/{sid}/revoke", sessionsStore.HandleRevoke(issuer))
	// Revoked-sid feed for resource servers (e.g. the confidential-ai enclave)
	// to poll so they can reject revoked tokens without a per-request callout.
	mux.HandleFunc("GET /sessions/revoked", sessionsStore.HandleListRevoked())
	// API keys: long-lived access tokens bound to a session (listable + revocable
	// via the routes above). The audience is a scoped default; the caller
	// (management-service) may override per app in the request body.
	mux.HandleFunc("POST /api-keys", sessionsStore.HandleCreateAPIKey(issuer, "privasys-inference"))
	mux.HandleFunc("GET /api-keys", sessionsStore.HandleListAPIKeys(issuer))
	mux.HandleFunc("PUT /sessions/{sid}/encauth", sessionsStore.HandlePutEncAuth(issuer))
	mux.HandleFunc("GET /sessions/{sid}/encauth", sessionsStore.HandleGetEncAuth(issuer))
	mux.HandleFunc("POST /sessions/{sid}/encauth/use", sessionsStore.HandleUseEncAuth(issuer, frameVerifier))
	mux.HandleFunc("POST /sessions/encauth", sessionsStore.HandlePostEncAuth(issuer))

	// Spend tokens (acting-subject plan v2): the user's standing consent for
	// an app to spend their credits (wallet / privasys.id/account), and the
	// sender-constrained token an app fetches per signed-in user and carries,
	// with a per-request proof, to every service it calls for that user.
	spendStore, err := spend.NewStore(db, sessionsStore)
	if err != nil {
		log.Fatalf("failed to open spend store: %v", err)
	}
	sessionsStore.SetRevokeHook(func(sid string) { _ = spendStore.RevokeBySID(sid) })
	// The subject an app sees for an account: through the client that stands
	// for the app (internal/clients), the account itself when none does.
	// None is given while that cannot be told (SectorOfApp), so no consent is
	// written under a subject the app does not use.
	subjectForApp := func(userID, appID string) string {
		sector, err := clientReg.SectorOfApp(appID)
		if err != nil {
			log.Printf("spend: no subject for a consent: %v", err)
			return ""
		}
		return issuer.SubjectFor(userID, sector)
	}
	// A consent follows its app when the client standing for it changes.
	clientReg.SetConsentMover(spendStore, issuer.SubjectFor)
	// The platform learns which account a consent's handle debits from a
	// signed statement delivered through this outbox (internal/spend/outbox.go).
	ledgerOutbox, err := spend.NewOutbox(db, []spend.OutboxTarget{
		{URL: cfg.MgmtURL, Token: cfg.IdpMgmtToken},
		{URL: cfg.MgmtDevURL, Token: cfg.MgmtDevToken},
	}, nil)
	if err != nil {
		log.Fatalf("failed to open ledger outbox: %v", err)
	}
	go ledgerOutbox.Run(context.Background(), 30*time.Second)
	spendHandler := spend.New(spend.Config{
		Store:      spendStore,
		Issuer:     issuer,
		SubjectFor: subjectForApp,
		Outbox:     ledgerOutbox,
		// A spend binding is signed by the passkey that opened the wallet
		// session, looked up here, never named by the wallet.
		SessionKey: func(r *http.Request) ([]byte, error) {
			const prefix = "Bearer wallet:"
			auth := r.Header.Get("Authorization")
			if !strings.HasPrefix(auth, prefix) {
				return nil, errors.New("not a wallet session")
			}
			return fido2Handler.SessionKey(strings.TrimPrefix(auth, prefix))
		},
		Auth: func(r *http.Request) (string, error) {
			userID, _, err := sessionsStore.AuthenticateBearer(r, issuer)
			return userID, err
		},
		Resolver: &spend.MgmtResolver{
			MgmtURL: cfg.MgmtURL, Token: cfg.IdpMgmtToken,
			Extra:      []spend.MgmtBase{{URL: cfg.MgmtDevURL, Token: cfg.MgmtDevToken}},
			ClientJWKS: clientReg.SpendJWKS,
		},
		Ensure:   spend.MgmtAccountEnsurer(cfg.MgmtURL, cfg.IdpMgmtToken, nil),
		TokenTTL: time.Duration(cfg.SpendTokenTTLHours) * time.Hour,
	})
	mux.HandleFunc("GET /spend/consents", spendHandler.HandleListConsents)
	mux.HandleFunc("POST /spend/consents", spendHandler.HandleGrantConsent)
	mux.HandleFunc("GET /spend/consents/{app_id}", spendHandler.HandleGetConsent)
	mux.HandleFunc("DELETE /spend/consents/{app_id}", spendHandler.HandleRevokeConsent)
	mux.HandleFunc("POST /spend/token", spendHandler.HandleToken)
	// Consents that predate subjects and handles get both, once, and the
	// platform is told their handles.
	if filled, err := spendStore.FillSubjects(subjectForApp); err != nil {
		log.Printf("spend: fill consent subjects: %v", err)
	} else if len(filled) > 0 {
		spendHandler.RegisterFilled(filled)
		log.Printf("spend: %d consent(s) given a subject and a handle", len(filled))
	}
	// App-initiated disclosures: an app the holder already uses (spend
	// consent) asks for attribute values with no browser involved (an
	// assistant opening a share link for its user). The holder approves in
	// their wallet through the same attribute-approval push as a step-up.
	disclosures := oidc.NewDisclosureStore()
	mux.HandleFunc("POST /spend/disclosures", oidc.HandleDisclosureRequest(clientReg, sessionStore, voucherMinter,
		fido2Handler.AttributeApprovalPusher(), disclosures, spendHandler))
	mux.HandleFunc("POST /spend/disclosures/{id}", oidc.HandleDisclosureResult(clientReg, sessionStore, codeStore,
		issuer, disclosures, spendHandler))
	// privasys.id/account: the user's account and billing surface (not every
	// user is a developer). Money stays in the management service; the page
	// calls it with the user's bearer.
	mux.HandleFunc("GET /account", oidc.HandleAccountPage(cfg.AccountAPIBase))
	mux.HandleFunc("GET /account/", oidc.HandleAccountPage(cfg.AccountAPIBase))
	mux.HandleFunc("GET /account/qr.js", oidc.HandleQRScript)
	// A non-enclave relying party registers where it publishes spend keys.
	mux.HandleFunc("POST /clients/{id}/spend", clients.HandleSetSpendJWKS(clientReg, cfg.AdminToken))
	mux.HandleFunc("POST /clients/{id}/subject", clients.HandleSetSubjectMode(clientReg, cfg.AdminToken))
	// The external identity providers a client's users may sign in with.
	mux.HandleFunc("POST /clients/{id}/social-providers", clients.HandleSetSocialProviders(clientReg, cfg.AdminToken))
	// The attested apps a client with its own subjects stands for.
	mux.HandleFunc("POST /clients/{id}/apps", clients.HandleSetAppIDs(clientReg, cfg.AdminToken))
	mux.HandleFunc("POST /clients/{id}/origins", clients.HandleSetAllowedOrigins(clientReg, cfg.AdminToken))
	mux.HandleFunc("POST /clients/{id}/relays", clients.HandleSetRelays(clientReg, cfg.AdminToken))
	mux.HandleFunc("POST /clients/{id}/privacy-policy", clients.HandleSetPrivacyPolicy(clientReg, cfg.AdminToken))
	// A tool client a person uses to reach any attested app (the explorer).
	mux.HandleFunc("POST /clients/{id}/any-app", clients.HandleSetAnyAppAudience(clientReg, cfg.AdminToken))
	// Each app's name and dashboard callbacks for the usage-insights sign-in,
	// registered by the control plane (clients/insights.go).
	insightsApp := clients.HandleInsightsApp(clientReg, cfg.AdminToken)
	mux.HandleFunc("PUT /clients/privasys-insights/apps/{app_id}", insightsApp)
	mux.HandleFunc("GET /clients/privasys-insights/apps/{app_id}", insightsApp)
	mux.HandleFunc("DELETE /clients/privasys-insights/apps/{app_id}", insightsApp)
	// Where an attested app is served, reported by its control plane: the
	// client standing for the app accepts sign-ins from those pages.
	mux.HandleFunc("POST /admin/apps/{app_id}/origins", clients.HandleSetAppOrigins(clientReg, cfg.AdminToken))

	// Wallet Instance Attestation: the wallet-provider JWKS (verifiers fetch it /
	// have it provisioned), a fresh challenge, and enrolment → a holder-bound WIA.
	mux.HandleFunc("GET /wallet-provider/jwks", wiaHandler.HandleJWKS)
	mux.HandleFunc("POST /wia/challenge", wiaHandler.HandleChallenge)
	mux.HandleFunc("POST /wia/enrol", wiaHandler.HandleEnrol)
	// F5: an iOS App Attest assertion over a holder key and a verifier c_nonce,
	// answered with a statement the verifier pins (internal/wia/keyattest.go).
	mux.HandleFunc("POST /wia/key-attestation", wiaHandler.HandleKeyAttestation)

	// UserInfo endpoint.
	mux.HandleFunc("GET /userinfo", oidc.HandleUserInfo(issuer, db))

	// FIDO2 endpoints — wallet connects here for registration/authentication.
	mux.HandleFunc("POST /fido2/register/begin", fido2Handler.BeginRegistration)
	mux.HandleFunc("POST /fido2/register/complete",
		fido2Handler.CompleteRegistration(codeStore, sessionStore))
	mux.HandleFunc("POST /fido2/authenticate/begin", fido2Handler.BeginAuthentication)
	mux.HandleFunc("POST /fido2/authenticate/complete",
		fido2Handler.CompleteAuthentication(codeStore, sessionStore))
	// Enclave Vault promote step-up (the vault promote-step-up design): a fresh WebAuthn
	// assertion bound to a specific promote, exchanged for an operation-bound
	// access token (aud = the vault audience).
	// An approval a page asks for through the SDK is held to that page and its
	// client (internal/fido2/vault_approval_page.go).
	fido2Handler.SetPageApprovalResolvers(fido2.PageApprovalResolvers{
		ClientOf: func(sid string) (string, bool) {
			s, err := sessionsStore.Get(sid)
			if err != nil || s == nil {
				return "", false
			}
			return s.ClientID, true
		},
		OriginOK: func(clientID, origin string) bool {
			c, err := clientReg.Get(clientID)
			return err == nil && c.AcceptsOrigin(origin)
		},
		AppsOf: clientReg.AppIDsOf,
	})
	mux.HandleFunc("POST /fido2/vault-approval/begin",
		fido2Handler.VaultApprovalBegin(issuer, "privasys-platform"))
	mux.HandleFunc("POST /fido2/vault-approval/complete",
		fido2Handler.VaultApprovalComplete(issuer, "privasys-platform"))
	// Browser ceremony page + the CLI's poll endpoint to collect the token the
	// page's /complete issued (the CLI drives /begin, the browser does the
	// passkey assertion + /complete). See the CLI stepup_browser.go driver.
	mux.HandleFunc("GET /fido2/vault-approval", fido2Handler.VaultApprovalPage())
	mux.HandleFunc("GET /fido2/vault-approval/token", fido2Handler.VaultApprovalToken(issuer))
	mux.HandleFunc("POST /fido2/vault-approval/holder-complete", fido2Handler.VaultApprovalHolderComplete())
	// The wallet lists its owner's pending approvals here (push arm of the flow).
	mux.HandleFunc("GET /fido2/vault-approval/pending", fido2Handler.VaultApprovalPending(issuer))
	mux.HandleFunc("GET /fido2/vault-approval/status", fido2Handler.VaultApprovalStatus())
	// One approval for a list of promotes and app policies (a host roll).
	mux.HandleFunc("POST /fido2/vault-approval/batch/begin", fido2Handler.VaultApprovalBatchBegin(issuer))
	mux.HandleFunc("GET /fido2/vault-approval/batch/pending", fido2Handler.VaultApprovalBatchPending())
	mux.HandleFunc("POST /fido2/vault-approval/batch/complete", fido2Handler.VaultApprovalBatchComplete(issuer, "privasys-platform"))
	mux.HandleFunc("GET /fido2/vault-approval/batch/token", fido2Handler.VaultApprovalBatchToken(issuer))
	mux.HandleFunc("POST /fido2/vault-approval/decline", fido2Handler.VaultApprovalDecline())
	mux.HandleFunc("POST /fido2/vault-approval/batch/decline", fido2Handler.VaultApprovalBatchDecline())
	// Attribute step-up (push arm): the wallet fetches the pending delta by
	// capability and posts the signed assertion plus the attribute values;
	// completion finishes the OIDC authorize session the browser is polling.
	mux.HandleFunc("GET /fido2/attribute-approval/pending", fido2Handler.AttributeApprovalPending(issuer))
	mux.HandleFunc("POST /fido2/attribute-approval/complete",
		fido2Handler.AttributeApprovalComplete(codeStore, sessionStore))

	// Vault key-creation grant (the key-creation-grants design): mints a
	// single-call grant so a caller holding the material (an app TEE via the
	// platform SA, or a CLI agent acting for a user) can create a key the
	// owner governs.
	mux.HandleFunc("POST /vault/key-creation-grant",
		vault.HandleKeyCreationGrant(issuer, db))

	// What a pending sign-in asks for and where it came from: for the wallet
	// and our services, never for a page.
	mux.HandleFunc("GET "+oidc.RequestPath, oidc.HandleSessionRequest(clientReg, sessionStore))

	// F5 presentations (internal/f5, oidc/f5.go). The holder-key registry
	// exists whether or not the path is on: removing a key revokes its
	// credentials, with no verifier involved.
	f5Config, err := present.Load(cfg.F5VerifierIssuer, cfg.F5VerifierJWKS, cfg.F5VerifierPins)
	if err != nil {
		log.Fatalf("f5: %v", err)
	}
	holderKeys, err := holders.New(db.DB)
	if err != nil {
		log.Fatalf("f5: holder keys: %v", err)
	}
	if f5Config != nil {
		oidc.SetF5(&oidc.F5{Config: f5Config, Holders: holderKeys})
		log.Printf("f5: presentations on, verifier %s (ES256 %s, ML-DSA-65 %s)", f5Config.Issuer, f5Config.ES256.Kid, f5Config.MLDSA.Kid)
	} else {
		log.Printf("f5: presentations off (no verifier pins)")
	}
	mux.HandleFunc("POST /session/presentation", oidc.HandlePresentation(sessionStore, fido2Handler.WalletSessionEntry(), fido2Handler.DeviceTagOf()))
	// A sign-in by notification reaches every phone of the identity a reach
	// handle names, sealed per phone (oidc/notify.go, signinpush).
	oidc.SetReachStore(db)
	mux.HandleFunc("POST /session/notify", oidc.HandleNotify(sessionStore, db, signinpush.Ringer(db)))
	mux.HandleFunc("POST /session/reach-handle/forget", oidc.HandleForgetReachHandle(db))
	// The browser's own entry, for a site it has not signed in to yet
	// (plans/signin-push-first-visit.md).
	mux.HandleFunc("POST /session/browser-handle", oidc.HandleBrowserHandle(sessionStore, db, frameVerifier))
	mux.HandleFunc("POST /session/browser-handle/replaces", oidc.HandleBrowserHandleReplaces(db))
	mux.HandleFunc("POST /session/browser-handle/forget", oidc.HandleForgetBrowserHandle(db))
	// The statement an allow-listed site (Drive) verifies once when it creates
	// a person's account-owned key (internal/ownerbinding).
	mux.Handle("POST /session/owner-binding", ownerbinding.New(issuer, clientReg, sessionsStore, strings.Split(cfg.OwnerBindingClients, ",")))
	mux.HandleFunc("POST /wallet/reach-handle", oidc.HandleReachHandle(sessionStore, db, fido2Handler.WalletSessionEntry()))
	mux.HandleFunc("DELETE /wallet/reach-handles", oidc.HandleForgetMyReachHandles(db, fido2Handler.WalletSessionEntry()))
	// A wallet that lost its credential store deregisters what its device registered.
	mux.HandleFunc("DELETE /wallet/holder-keys/device", oidc.HandleRemoveDeviceHolderKeys(holderKeys, fido2Handler.WalletSessionEntry(), fido2Handler.DeviceTagOf()))
	// The fraud path: a production platform admin removes an account's holder
	// keys (every app, or one) with their own token and passkey, audited
	// (fido2/holder_deregister.go).
	mux.HandleFunc("POST /admin/holder-keys/deregister/begin", fido2Handler.HolderDeregisterBegin(issuer, holderKeys))
	mux.HandleFunc("POST /admin/holder-keys/deregister/complete", fido2Handler.HolderDeregisterComplete(holderKeys))

	// Session status — browser polls this to know when wallet approved.
	mux.HandleFunc("GET /session/status", oidc.HandleSessionStatus(sessionStore))

	// Session complete — frame-host calls this after relay/social auth.
	mux.HandleFunc("POST /session/complete", oidc.HandleSessionComplete(codeStore, sessionStore))
	mux.HandleFunc("POST "+oidc.ReleasePath, oidc.HandleRelease(sessionStore))
	// Wallet-asserted session completion: the wallet app proves possession of
	// its WIA-bound holder key over the pending session id, which is the ONLY
	// way a token gains the non-identifying `wallet` class (the
	// free_for:["wallet"] API-fee exemption). Handles both orders of the race
	// with completion: a pending session is marked, an already-completed one
	// has its auth code patched.
	mux.HandleFunc("POST /session/assert-wallet", wiaHandler.HandleAssertSession(
		func(sessionID, instanceKey string) wia.AssertOutcome {
			code, ok := sessionStore.MarkWalletAsserted(sessionID, instanceKey)
			if !ok {
				return wia.AssertSessionNotFound
			}
			if code != "" {
				codeStore.MarkWalletVerified(code)
				return wia.AssertPatchedCompletedCode
			}
			return wia.AssertMarked
		}))

	// Social IdP federation.
	socialProviders := social.NewProviders()
	social.RegisterDefaults(socialProviders, social.Credentials{
		GitHubClientID: cfg.GitHubClientID, GitHubClientSecret: cfg.GitHubClientSecret,
		GoogleClientID: cfg.GoogleClientID, GoogleClientSecret: cfg.GoogleClientSecret,
		MicrosoftClientID: cfg.MicrosoftClientID, MicrosoftClientSecret: cfg.MicrosoftClientSecret,
		LinkedInClientID: cfg.LinkedInClientID, LinkedInClientSecret: cfg.LinkedInClientSecret,
	})

	socialHandler := social.NewHandler(socialProviders, codeStore, sessionStore, cfg.IssuerURL)
	// A client's registration is the ceiling on the providers its users may
	// sign in with; the page's preference can only narrow it.
	socialHandler.SetClientPolicy(clientReg.SocialProvidersOf)
	// A client may bring its own upstream registration for a provider.
	federationSvc := federation.NewService(clientReg, federation.ResolveKeyService())
	socialHandler.SetFederation(federationSvc.ProviderForRoute, federationSvc.DisplayNames, federationSvc.Icons, federationSvc.Own)
	mux.HandleFunc("POST /clients/{id}/federation/{provider}", federationSvc.HandleSet(cfg.AdminToken))
	mux.HandleFunc("POST /clients/{id}/federation/{provider}/confirm", federationSvc.HandleConfirm(cfg.AdminToken))
	mux.HandleFunc("GET /clients/{id}/federation", federationSvc.HandleList(cfg.AdminToken))
	mux.HandleFunc("GET /admin/federation/expiries", federationSvc.HandleExpiries(cfg.AdminToken))
	mux.HandleFunc("GET /auth/social", socialHandler.HandleRedirect)
	mux.HandleFunc("GET /auth/social/callback", socialHandler.HandleCallback)
	mux.HandleFunc("GET /auth/social/providers", socialHandler.HandleProviders)
	// Wallet profile-linking (reuses the same providers/secrets; no OIDC session).
	mux.HandleFunc("GET /wallet/link", socialHandler.HandleWalletLink)
	mux.HandleFunc("GET /wallet/link/result", socialHandler.HandleWalletLinkResult)

	// Referential value sets (e.g. /referential/locale.json) — the single source
	// for enumerated attribute values, fetched by the wallet/SDK so they don't
	// bundle their own copy. Referenced from canonical-attributes.json valuesUrl.
	mux.HandleFunc("GET /referential/{file}", func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimSuffix(r.PathValue("file"), ".json")
		// ?lang=<tag> serves the same values with labels in that language.
		body, ok := attributes.ReferentialFileLang(name, r.URL.Query().Get("lang"))
		if !ok {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "public, max-age=3600")
		// Public static data, fetched cross-origin by portal/SDK pickers.
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Write(body)
	})

	// Client registration (admin endpoint).
	mux.HandleFunc("POST /clients", clients.HandleRegister(clientReg, cfg.AdminToken))
	// What a client may request (public), for its own attribute picker.
	mux.HandleFunc("GET /clients/{id}/attributes", clients.HandleClientAttributes(clientReg))
	// Widen or narrow that list without re-registering the client (admin).
	mux.HandleFunc("POST /clients/{id}/attributes", clients.HandleSetRequiredAttributes(clientReg, cfg.AdminToken))
	// Flag a client as a billable relying party + link its billing account
	// (the attribute-marketplace consumer side).
	mux.HandleFunc("POST /clients/{id}/billing", clients.HandleSetBilling(clientReg, cfg.AdminToken))
	// Internal: resolve a relying party's rp_id to its funded billing account
	// for the API-fee sponsor path (x-privasys.price). Shared mgmt-token gated.
	mux.HandleFunc("GET /internal/clients/resolve-rp", clients.HandleResolveRP(clientReg, cfg.IdpMgmtToken))
	mux.HandleFunc("GET /internal/clients/{id}/apps", clients.HandleClientAppsRead(clientReg, cfg.IdpMgmtToken))

	// Admin: metrics and role management.
	mux.HandleFunc("GET /admin/metrics", admin.HandleGetMetrics(db, cfg.AdminToken))
	// App-initiated wallet notifications (mgmt forwards on behalf of an
	// attested confidential app; payload sealed to the wallet's key).
	// Capability requests are also remembered for the holder's wallet to
	// list (routes beside the grants index below), so a swiped-away push
	// does not strand the ask.
	capabilityAsks := capasks.New()
	// The account behind the subject an app sees, through the relationship
	// row its holder's sign-in wrote; for an app whose client shares the
	// account id, the subject is the account and need only exist.
	holderOfApp := func(sub, appID string) (string, bool) {
		clientID := clientReg.ClientOfApp(appID)
		if clientID == "" || clientReg.SectorOf(clientID) == "" {
			return sub, db.UserExists(sub)
		}
		return sessionsStore.HolderOf(sub, clientID)
	}
	// Apps a holder silenced, kept as keyed hashes of the pairs they chose
	// and nothing else; the wallet's switch is registered below with the
	// grants index. See internal/notifymute.
	notifyMutes := notifymute.New(db, issuer.DeriveSecret("notify-mute"))
	// App messages waiting on the holder (a request or an invitation), kept
	// sealed for a few days so a missed push still reaches the wallet; listed
	// beside the notify mutes below. See internal/appmessages.
	appMessages, err := appmessages.New(db.DB)
	if err != nil {
		log.Fatalf("app messages: %v", err)
	}
	mux.HandleFunc("POST /admin/notify", admin.HandleNotify(db, cfg.AdminToken, capabilityAsks, notifyMutes, holderOfApp, appMessages))
	mux.HandleFunc("POST /admin/subjects/for", admin.HandleSubjectsFor(issuer, clientReg.ProspectiveSubjectSector, cfg.AdminToken))
	mux.HandleFunc("POST /admin/roles", admin.HandleGrantRole(db, cfg.AdminToken))
	mux.HandleFunc("DELETE /admin/roles", admin.HandleRevokeRole(db, cfg.AdminToken))
	mux.HandleFunc("GET /admin/roles", admin.HandleListRoles(db, cfg.AdminToken))

	// Admin: app-scoped roles (privasys-platform:app:<uuid>:owner|admin).
	// Callable by the management-service SA (AppRoleAdminRole), not just the
	// static admin token — mgmt syncs per-app team roles here so enclaves can
	// gate the configure surface from the caller's token alone.
	mux.HandleFunc("POST /admin/app-roles", admin.HandleGrantAppRole(db, issuer, cfg.AdminToken))
	mux.HandleFunc("DELETE /admin/app-roles", admin.HandleRevokeAppRole(db, issuer, cfg.AdminToken))

	// Admin: service account management.
	mux.HandleFunc("GET /admin/service-accounts", admin.HandleListServiceAccounts(db, cfg.AdminToken))
	mux.HandleFunc("POST /admin/service-accounts", admin.HandleCreateServiceAccount(db, cfg.AdminToken))
	mux.HandleFunc("POST /admin/service-accounts/{id}/key", admin.HandleSetServiceAccountKey(db, cfg.AdminToken))
	mux.HandleFunc("POST /admin/service-accounts/{id}/audiences", admin.HandleSetServiceAccountAudiences(db, cfg.AdminToken))
	mux.HandleFunc("POST /admin/service-accounts/{id}/long-lived", admin.HandleSetServiceAccountLongLived(db, cfg.AdminToken))
	mux.HandleFunc("DELETE /admin/service-accounts/{id}", admin.HandleDeleteServiceAccount(db, cfg.AdminToken))

	// Admin: end every sign-in in a page made before a moment.
	mux.HandleFunc("POST /admin/sessions/end", admin.HandleEndSignIns(sessionsStore, cfg.AdminToken))

	// Account recovery & guardian management.
	recoveryMailer := &recovery.Mailer{
		TenantID:     cfg.AzureTenantID,
		ClientID:     cfg.AzureClientID,
		ClientSecret: cfg.AzureClientSecret,
		Sender:       cfg.MailSender,
	}
	// Wallet error reports. Unauthenticated by design: a holder who cannot sign
	// in is exactly the holder who needs to report something. Reuses the Graph
	// credentials above and mails a fixed inbox, never one from the request.
	supportHandler := support.NewHandler(recoveryMailer, cfg.SupportEmail)
	mux.HandleFunc("POST /wallet/report", supportHandler.HandleReport)

	recoveryHandler := recovery.NewHandler(db, recoveryMailer, issuer)
	recoveryHandler.SetWalletSessionResolver(fido2Handler.WalletSessionResolver())
	recoveryHandler.SetTombstoneKey(issuer.DeriveSecret("credential-tombstone"))
	recoveryHandler.SetWalletSessionEnder(fido2Handler.WalletSessionEnder())
	recoveryHandler.SetSessionCredential(fido2Handler.SessionCredential)
	// Set once the wallet that sends only the phrase hash is the enforced
	// minimum on both platforms: a recovery that sends the phrase is refused,
	// and a registration is never given a phrase this server made.
	noPlaintextPhrase := os.Getenv("IDP_RECOVERY_REFUSE_PLAINTEXT_PHRASE") == "true"
	recoveryHandler.SetRefusePlaintextPhrase(noPlaintextPhrase)
	fido2Handler.SetNoServerPhrase(noPlaintextPhrase)
	recoveryHandler.SetHolderKeyRemover(func(userID string, tags []string) {
		var err error
		if tags == nil {
			_, err = holderKeys.RemoveUser(userID)
		}
		for _, t := range tags {
			if _, e := holderKeys.RemoveDevice(userID, t); e != nil {
				err = e
			}
		}
		if err != nil {
			log.Printf("[recovery] f5 holder keys: %v", err)
		}
	})
	recoveryHandler.SetSealedSessionRevoker(func(userID string) {
		n, err := sessionsStore.RevokeAllForUser(userID)
		if err != nil {
			log.Printf("[recovery] end sealed sessions of %s…: %v", userID[:min(8, len(userID))], err)
			return
		}
		log.Printf("[recovery] ended %d sealed session(s) of %s…", n, userID[:min(8, len(userID))])
	})
	// Deleting an account, 7 days after the holder asks: independent marks
	// per user_id, made by the wallet for each identity it holds. See
	// internal/accountdeletion.
	var deletionCP accountdeletion.ControlPlane
	if cfg.MgmtURL != "" && cfg.IdpMgmtToken != "" {
		deletionCP = &accountdeletion.MgmtControlPlane{URL: cfg.MgmtURL, Token: cfg.IdpMgmtToken}
	}
	accountDeletion := accountdeletion.New(accountdeletion.Deps{
		DB:                 db,
		AuthBearer:         recoveryHandler.WalletSessionOrPlatformToken,
		WalletSession:      recoveryHandler.WalletSession,
		FreshWalletSession: fido2Handler.FreshSession,
		VerifyIdentity:     recoveryHandler.VerifyIdentitySignature,
		PlatformSubject: func(userID string) string {
			return issuer.SubjectFor(userID, clientReg.SectorOf("privasys-platform"))
		},
		RevokeSpend: func(userID string) {
			consents, err := spendStore.List(userID)
			if err != nil {
				log.Printf("[account-deletion] list spend consents: %v", err)
				return
			}
			for _, c := range consents {
				if err := spendStore.Revoke(userID, c.AppID); err == nil {
					spendHandler.NotifyRevoked(c)
				}
			}
		},
		EndWalletSessions: fido2Handler.WalletSessionEnder(),
		RevokeSessions: func(userID string) {
			if _, err := holderKeys.RemoveUser(userID); err != nil {
				log.Printf("[account-deletion] f5 holder keys: %v", err)
			}
			if _, err := sessionsStore.RevokeAllForUser(userID); err != nil {
				log.Printf("[account-deletion] end sessions: %v", err)
			}
		},
		TombstoneKey: issuer.DeriveSecret("credential-tombstone"),
		ControlPlane: deletionCP,
		PageURL:      cfg.IssuerURL + "/account/delete",
		ConfirmURL:   cfg.IssuerURL + "/account/delete/confirm",
		Push: func(ctx context.Context, userID string, m push.Message) error {
			return push.Notify(ctx, db, userID, m)
		},
	})
	fido2Handler.SetOnFirstCredential(accountDeletion.CancelForRecovery)
	go accountDeletion.Run(context.Background(), 5*time.Minute)

	appForms := fido2Handler.NewAppForms(appMessages, issuer, recoveryHandler.WalletSessionOrPlatformToken)
	approvals := fido2Handler.NewApprovals(appMessages, issuer, recoveryHandler.WalletSessionOrPlatformToken)
	// An app's export role: who besides the key's owner may export its storage
	// key (internal/exportrole). Started by a person from the portal or the CLI
	// with their own platform sign-in, completed by their own Wallet card, and
	// told to the platform's control plane, which emails the owner.
	exportOutbox, err := exportrole.NewOutbox(db, map[string]exportrole.Target{
		tokens.PlatformAudience:           {URL: cfg.MgmtURL},
		tokens.PlatformAudience + "-test": {URL: cfg.MgmtDevURL},
	}, func(audience string) (string, error) {
		// Five minutes, one role, a subject that is no account: good for the
		// events route of that audience's control plane and nothing else.
		return issuer.IssueAccessTokenWithTTL(exportrole.EventsSub, audience, "",
			[]string{exportrole.EventsRole(audience)}, nil, 5*time.Minute)
	}, nil)
	if err != nil {
		log.Fatalf("export role outbox: %v", err)
	}
	exportRoles, err := exportrole.New(db, exportOutbox)
	if err != nil {
		log.Fatalf("export roles: %v", err)
	}
	go exportOutbox.Run(context.Background(), 30*time.Second, exportRoles.Sweep)
	admin.OnExportRoleRemoved = exportRoles.OperatorRemoved
	// Account fingerprints: what a person compares in place of an account id
	// (accountfp). The key never leaves this process.
	accountFP := accountfp.New(issuer.DeriveSecret(accountfp.Label))
	roleGrants := fido2Handler.NewRoleGrants(db, exportRoles, accountFP, recoveryHandler.WalletSession)
	exportRoleRoutes := &exportrole.Handlers{S: exportRoles, Person: platformPerson(issuer, sessionsStore), Started: roleGrants.Notify, FP: accountFP}
	registerExportRoleRoutes(mux, exportRoleRoutes, roleGrants)
	// The binding challenge rides in the pushes the holder sees.
	push.SetBindChallenge(recoveryHandler.BindChallengeFor)
	registerAccountRoutes(mux, accountRoutes{
		recovery: recoveryHandler, deletion: accountDeletion, mutes: notifyMutes, messages: appMessages,
		asks: capabilityAsks, forms: appForms, approvals: approvals,
		removeApp: &apps.Remover{
			Sessions: sessionsStore, Spend: spendStore, Asks: capabilityAsks, Messages: appMessages, Clients: clientReg,
			OnConsentRevoked: spendHandler.NotifyRevoked,
			HolderKeys: func(userID, clientID string) error {
				_, err := holderKeys.RemoveClient(userID, clientID)
				return err
			},
		},
	})

	// Health.
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"status":"ok"}`))
	})

	// Bootstrap admin user if configured.
	admin.MaybeBootstrapAdmin(db, cfg.BootstrapAdmin)

	// Push delivery receipts. Separate from the hourly cleanup because a
	// receipt is the ONLY place most delivery failures surface, and an hour is
	// far too long to learn that a device stopped accepting notifications. On
	// 2026-09-07 five hours of undelivered pushes produced no log line at all,
	// because nothing ever read them.
	go func() {
		ticker := time.NewTicker(2 * time.Minute)
		defer ticker.Stop()
		for range ticker.C {
			push.SweepReceipts(context.Background(), db)
		}
	}()

	// The number on the wallet's icon: what waits on its holder, sent with a
	// request's own push and corrected when one is answered or lapses.
	if t := strings.TrimSpace(os.Getenv("IDP_EXPO_ACCESS_TOKEN")); t != "" {
		push.SetAccessToken(t)
		log.Printf("push: sends are authenticated to Expo")
	} else {
		log.Printf("push: no Expo access token configured; sends are unauthenticated")
	}
	badges := push.NewBadges(db, push.For(db))
	push.SetBadges(badges)
	// What apps sent and privasys.id keeps for the wallet to list counts too,
	// from where it is kept, so it leaves the number however it ends.
	badges.AddSource(func(userID string) int { return len(capabilityAsks.ListFor(userID)) })
	badges.AddSource(func(userID string) int { return len(appMessages.ListFor(userID)) })
	go badges.Run(context.Background(), time.Second)

	// Periodic cleanup of expired refresh tokens, recovery records, and invitations.
	go func() {
		ticker := time.NewTicker(1 * time.Hour)
		defer ticker.Stop()
		for range ticker.C {
			db.CleanupExpiredRefreshTokens()
			db.CleanupExpiredRecoveryRequests()
			db.CleanupExpiredGuardianInvites()
			db.CleanupExpiredRateLimits()
			db.CleanupStalePushTickets()
			sessionsStore.CleanupExpired()
			db.SweepReachHandles()
		}
	}()

	// Every call to the operator's routes is recorded beside the database.
	record, err := adminauth.OpenRecord(filepath.Join(filepath.Dir(cfg.DBPath), "admin-record.jsonl"))
	if err != nil {
		log.Fatalf("admin record: %v", err)
	}
	// Every token a service account is given or refused is recorded beside
	// the database too: 64 MiB a file, eight files set aside.
	grants, err := grantrecord.Open(filepath.Join(filepath.Dir(cfg.DBPath), "grant-record.jsonl"), 64<<20, 8)
	if err != nil {
		log.Fatalf("grant record: %v", err)
	}
	oidc.SetGrantRecord(grants)
	// CORS middleware.
	handler := corsMiddleware(fido2Handler.GuardSignInSessions(record.Wrap(mux)))

	srv := &http.Server{
		Addr:         cfg.ListenAddr(),
		Handler:      handler,
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 30 * time.Second,
		IdleTimeout:  120 * time.Second,
	}

	// Graceful shutdown.
	go func() {
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
		<-sigCh
		log.Println("shutting down...")
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		srv.Shutdown(ctx)
	}()

	if err := srv.ListenAndServe(); err != http.ErrServerClosed {
		log.Fatalf("server error: %v", err)
	}
	log.Println("stopped")
}

func corsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// The hosted sign-in's page and reads are privasys.id's own: no other
		// page may read them, cookie or not (oidc/signin.go).
		if r.URL.Path == oidc.RequestPath || r.URL.Path == "/signin" || strings.HasPrefix(r.URL.Path, "/signin/") {
			next.ServeHTTP(w, r)
			return
		}
		origin := r.Header.Get("Origin")
		if origin != "" {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
			w.Header().Set("Access-Control-Allow-Credentials", "true")
			w.Header().Set("Access-Control-Max-Age", "86400")
		}
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}
