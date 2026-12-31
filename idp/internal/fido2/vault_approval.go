// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

package fido2

// Enclave Vault promote step-up (the vault promote-step-up design).
//
// A vault key's promote rule may carry Condition::OidcStepUp{operation_bound},
// requiring the owner's bearer to additionally prove a fresh WebAuthn assertion
// bound to THIS promote. This grant produces that token:
//
//	POST /fido2/vault-approval/begin     (Bearer owner token; body = the op tuple)
//	    -> WebAuthn CredentialAssertion whose challenge IS the operation binding
//	POST /fido2/vault-approval/complete?challenge=<vault_op>  (the assertion)
//	    -> { access_token } : owner-sub, amr:["webauthn"], vault_op, nonce, exp
//
// The vault recomputes vault_op from (handle, promoted measurement,
// policy_version) + the token's (nonce, exp) and checks it, so a stolen bearer
// plus a captured approval cannot promote a different/forged measurement.

import (
	"crypto/rand"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/protocol"

	"github.com/Privasys/idp/internal/push"
	"github.com/Privasys/idp/internal/site"
	"github.com/Privasys/idp/internal/tokens"
	"github.com/Privasys/idp/internal/vaultbinding"
)

// vaultApprovalPage is the browser ceremony page the CLI opens: it reads the
// WebAuthn options the CLI passed in the URL fragment, runs
// navigator.credentials.get() against the owner's passkey, and POSTs the
// assertion to /fido2/vault-approval/complete. Served same-origin so the
// assertion validates against the IdP RP ID. See stepup_browser.go in the CLI.
//
//go:embed vault_approval.html
var vaultApprovalPage []byte

// VaultApprovalPage serves GET /fido2/vault-approval (the ceremony page).
func (h *Handler) VaultApprovalPage() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Write(vaultApprovalPageRendered)
	}
}

// vaultResultStore briefly holds the operation-bound token issued by
// VaultApprovalComplete, keyed by vault_op, so the CLI (which drove /begin but
// not /complete, since the browser did) can collect it by polling. The token is
// owner-scoped (only the matching sub may fetch it) and single-use.
type vaultResultStore struct {
	mu      sync.Mutex
	results map[string]vaultResultEntry
	// outcomes remembers how each approval ended, for the approval page,
	// after the initiator has collected the token (a take is single-use).
	// It holds no token: only approved or declined.
	outcomes map[string]vaultOutcome
}

type vaultOutcome struct {
	declined  bool
	expiresAt time.Time
	// collectedBy is the subject that took the token, once it has been taken:
	// a token is handed out once, and the one it was handed to is told so if
	// it asks again, instead of being told to keep waiting.
	collectedBy string
}

type vaultResultEntry struct {
	sub   string
	token string
	// proof is a holder approval's answer, handed to the caller in place of
	// a token (VaultApprovalHolderComplete).
	proof     json.RawMessage
	declined  bool // the owner declined on the phone: no token will come
	expiresAt time.Time
}

func newVaultResultStore() *vaultResultStore {
	s := &vaultResultStore{results: make(map[string]vaultResultEntry)}
	go func() {
		for {
			time.Sleep(time.Minute)
			s.cleanup()
		}
	}()
	return s
}

func (s *vaultResultStore) put(vaultOp, sub, token string, exp int64) {
	s.mu.Lock()
	s.results[vaultOp] = vaultResultEntry{sub: sub, token: token, expiresAt: time.Unix(exp, 0)}
	s.recordOutcome(vaultOp, false, time.Unix(exp, 0))
	s.mu.Unlock()
}

// putProof stashes a holder approval's proof, as put does a token.
func (s *vaultResultStore) putProof(vaultOp, sub string, proof json.RawMessage, exp int64) {
	s.mu.Lock()
	s.results[vaultOp] = vaultResultEntry{sub: sub, proof: proof, expiresAt: time.Unix(exp, 0)}
	s.recordOutcome(vaultOp, false, time.Unix(exp, 0))
	s.mu.Unlock()
}

// recordOutcome notes how vaultOp ended. Callers hold s.mu.
func (s *vaultResultStore) recordOutcome(vaultOp string, declined bool, expiresAt time.Time) {
	if s.outcomes == nil {
		s.outcomes = make(map[string]vaultOutcome)
	}
	s.outcomes[vaultOp] = vaultOutcome{declined: declined, expiresAt: expiresAt}
}

// outcome reports how vaultOp ended: "approved", "declined", or "" when it
// has not ended or is no longer known.
func (s *vaultResultStore) outcome(vaultOp string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	o, ok := s.outcomes[vaultOp]
	if !ok || time.Now().After(o.expiresAt) {
		return ""
	}
	if o.declined {
		return "declined"
	}
	return "approved"
}

// decline records that the owner refused vaultOp, so the initiator's poll ends.
func (s *vaultResultStore) decline(vaultOp, sub string, expiresAt time.Time) {
	s.mu.Lock()
	s.results[vaultOp] = vaultResultEntry{sub: sub, declined: true, expiresAt: expiresAt}
	s.recordOutcome(vaultOp, true, expiresAt)
	s.mu.Unlock()
}

// take returns the stashed result for vaultOp iff it exists, has not expired,
// and belongs to sub: a token, or a refusal. It is single-use: a hit is
// deleted. The bool reports whether a (live, sub-matching) entry was found.
func (s *vaultResultStore) take(vaultOp, sub string) (vaultResultEntry, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.results[vaultOp]
	if !ok || time.Now().After(e.expiresAt) || e.sub != sub {
		return vaultResultEntry{}, false
	}
	delete(s.results, vaultOp)
	if o, known := s.outcomes[vaultOp]; known && !e.declined {
		o.collectedBy = sub
		s.outcomes[vaultOp] = o
	}
	return e, true
}

// collected reports whether sub has already taken the token for vaultOp. Only
// the subject that took it learns this: to anyone else the request is, as
// before, simply not theirs to see.
func (s *vaultResultStore) collected(vaultOp, sub string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	o, ok := s.outcomes[vaultOp]
	return ok && sub != "" && o.collectedBy == sub && !time.Now().After(o.expiresAt)
}

func (s *vaultResultStore) cleanup() {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	for k, v := range s.results {
		if now.After(v.expiresAt) {
			delete(s.results, k)
		}
	}
	for k, v := range s.outcomes {
		if now.After(v.expiresAt) {
			delete(s.outcomes, k)
		}
	}
}

// VaultApprovalToken handles GET /fido2/vault-approval/token?challenge=<vault_op>.
//
// Auth: Authorization: Bearer <owner access token> (the same owner that drove
// /begin). Returns { access_token, expires_at } once the browser has completed
// the ceremony and the token was stashed; 202 while still pending. Single-use.
func (h *Handler) VaultApprovalToken(iss *tokens.Issuer) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sub, err := bearerSubject(r, iss)
		if err != nil {
			errorJSON(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		vaultOp := r.URL.Query().Get("challenge")
		if vaultOp == "" {
			errorJSON(w, http.StatusBadRequest, "challenge required")
			return
		}
		res, ok := h.vaultResults.take(vaultOp, sub)
		if !ok {
			// Handed out already, to this same subject: say so. "pending" here
			// told a caller that had lost the token to wait for one that would
			// never come.
			if h.vaultResults.collected(vaultOp, sub) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusGone)
				_, _ = w.Write([]byte(`{"status":"collected"}`))
				return
			}
			// Not yet completed (or expired / not this owner's): tell the CLI to
			// keep polling.
			w.WriteHeader(http.StatusAccepted)
			writeJSON(w, map[string]string{"status": "pending"})
			return
		}
		if res.declined {
			writeDeclined(w)
			return
		}
		// When a token leaves, and to whom: the approval line says it was
		// stashed, and without this one nothing says it was ever collected.
		if res.proof != nil {
			log.Printf("fido2: vault-approval holder proof COLLECTED by %s (vault_op %s) from %s", sub, logField(vaultOp), vaultPeer(r))
			writeJSON(w, map[string]json.RawMessage{"holder_proof": res.proof})
			return
		}
		log.Printf("fido2: vault-approval token COLLECTED by %s (vault_op %s) from %s", sub, logField(vaultOp), vaultPeer(r))
		writeJSON(w, map[string]string{"access_token": res.token})
	}
}

// VaultApprovalStatus handles GET /fido2/vault-approval/status?challenge=<vault_op>.
//
// Where one approval stands, for the approval page: "pending" while it waits,
// "approved" or "declined" once answered (whether in the wallet or with a
// passkey on the page), "gone" when it expired or was never known. As for GET
// pending, the challenge is the capability; this tells its holder only the
// outcome, never a token.
func (h *Handler) VaultApprovalStatus() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		vaultOp := r.URL.Query().Get("challenge")
		if vaultOp == "" {
			errorJSON(w, http.StatusBadRequest, "challenge required")
			return
		}
		status := "gone"
		if _, ok := h.vaultPending.get(vaultOp); ok {
			status = "pending"
		} else if o := h.vaultResults.outcome(vaultOp); o != "" {
			status = o
		}
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, map[string]string{"status": status})
	}
}

// vaultApprovalMaxTTL bounds how long a pending approval (and the token it
// yields) stays live. Long enough for a human to reach their phone, short
// enough that an unnoticed request cannot linger.
const vaultApprovalMaxTTL = int64(300)

// VaultApprovalBegin handles POST /fido2/vault-approval/begin.
//
// Auth: Authorization: Bearer <owner access token>. Body:
//
//	{"handle":"...", "measurement_digest":"<hex>", "policy_version":N, "ttl_seconds":120}
//
// Returns the standard WebAuthn CredentialAssertion; its challenge IS the
// operation binding, so a verified assertion proves approval of this exact op.
func (h *Handler) VaultApprovalBegin(iss *tokens.Issuer, audience string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sub, err := bearerSubject(r, iss)
		if err != nil {
			errorJSON(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		var req struct {
			// Operation discriminates the bound op. "promote" (default) binds
			// the promoted profile's measurement; "export" has no target
			// measurement and binds the empty measurement slot, matching the
			// vault's handle_export OpBinding.
			Operation string `json:"operation"`
			// Audience is the aud of the token this approval yields: the
			// audience the target vaults accept (one of the platform
			// audiences). Empty = the default audience.
			Audience          string `json:"audience"`
			Handle            string `json:"handle"`
			MeasurementDigest string `json:"measurement_digest"`
			PolicyVersion     uint64 `json:"policy_version"`
			TTLSeconds        int64  `json:"ttl_seconds"`
			// The approval binding (vault_approval_binding.go), switched on by
			// binding_version 2: the approval names the vaults it is for and
			// binds its target, which replaces measurement_digest.
			BindingVersion   int                          `json:"binding_version"`
			Target           string                       `json:"target"`
			Members          []string                     `json:"members"`
			MemberIdentities []vaultbinding.VaultIdentity `json:"member_identities"`
			IssuerIndex      uint32                       `json:"issuer_index"`
			NewPolicy        json.RawMessage              `json:"new_policy"`
			// update_policy_from only: the policy being replaced, as the
			// vault's GetPolicy returns it.
			CurrentPolicy json.RawMessage `json:"current_policy"`
			// delete_after only: the created successor the old key waits for.
			SuccessorHandle string `json:"successor_handle"`
			// A holder approval (the approval binding): the key's rule names the
			// holder as approver, and holder_head is the record head the caller
			// read from the vaults. The owner's phone signs the binding with its
			// approval key; the caller collects that proof from /token.
			HolderID   string `json:"holder_id"`
			HolderHead string `json:"holder_head"`
			// app_policy only: the policy document exactly as
			// signed, for the wallet to show. Its SHA-256 must be the target.
			Document *string `json:"document"`
			// app_recovery only: what the recovery grants, for the
			// wallet to show. Its digest must be the target.
			Recovery *appRecovery `json:"recovery"`
			// av_genesis only: the verifier's genesis statement, a JSON object,
			// for the wallet to check and show. The SHA-256 of
			// "privasys-av-genesis/v1\n" and its RFC 8785 form must be the target.
			Genesis json.RawMessage `json:"genesis"`
			// Advisory display context for the approver's wallet. Not part of the
			// vault_op binding — the vault enforces only the operation tuple.
			// Page is set by privasys.id's own sign-in frame when a page asks
			// for this approval through the SDK (AuthFrame.approve): the page
			// it serves. The approval is then held to that page and its client
			// (vault_approval_page.go).
			Page *struct {
				Origin string `json:"origin"`
			} `json:"page"`
			Context struct {
				AppName string `json:"app_name"`
				Version string `json:"version"`
				Source  string `json:"source"`
				KeyType string `json:"key_type"`
				// Summary says in plain words what the operation does, e.g.
				// the callers an app policy admits, so a widened list is
				// visible before the approver taps. Display only, like the rest.
				Summary string `json:"summary"`
				// Identifiers the wallet uses to fetch release provenance
				// (published release + code-diff) from mgmt itself.
				AppID     string `json:"app_id"`
				VersionID string `json:"version_id"`
				// Promote only: the new version's network-confinement
				// profile and the profiles in force, for the wallet to show
				// (profileContext). Bound by nothing.
				TargetProfile   string `json:"target_profile"`
				CurrentProfiles string `json:"current_profiles"`
				// App policy only: the policy in force, for the wallet to
				// show what changes (currentDocumentContext). Bound by nothing.
				CurrentDocument string `json:"current_document"`
				// VaultRelease is the vaults' release tag (e.g.
				// "vault-v0.41.0"), a hint for the wallet's own lookup. The
				// wallet verifies that release itself.
				VaultRelease string `json:"vault_release"`
				// Reshare only: the inputs of the resharing context, so the
				// wallet can recompute measurement_digest and show the target
				// vault build as its published release. Display only: a value
				// that does not match the digest fails the wallet's check.
				TargetMrenclave string `json:"target_mrenclave"`
				TargetVaults    string `json:"target_vaults"`
				Threshold       string `json:"threshold"`
				Helpers         string `json:"helpers"`
				PublicKey       string `json:"public_key"`
			} `json:"context"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil || req.Handle == "" {
			errorJSON(w, http.StatusBadRequest, "handle required")
			return
		}
		aud, err := vaultApprovalAudience(req.Audience, audience)
		if err != nil {
			errorJSON(w, http.StatusBadRequest, err.Error())
			return
		}
		// Every approval is on the approval binding (wire formats §5, §16): the vault's
		// operations and an app's own.
		if req.BindingVersion != 2 {
			errorJSON(w, http.StatusBadRequest, "binding_version 2 required")
			return
		}
		opFields := vaultOpFields{
			Operation: req.Operation, Handle: req.Handle, Target: req.Target, PolicyVersion: req.PolicyVersion,
			Members: req.Members, IssuerIndex: req.IssuerIndex, NewPolicy: req.NewPolicy,
			SuccessorHandle: req.SuccessorHandle, CurrentPolicy: req.CurrentPolicy,
			HolderID: req.HolderID, HolderHead: req.HolderHead, Document: req.Document, Recovery: req.Recovery,
			Genesis: req.Genesis,
		}
		if err := checkHolderFields(req.HolderID, req.HolderHead); err != nil {
			errorJSON(w, http.StatusBadRequest, err.Error())
			return
		}
		deleteAfter := req.Operation == string(vaultbinding.BindDeleteAfter)
		if deleteAfter {
			opFields.TTLSeconds = req.TTLSeconds
		}
		var opTarget string
		if opTarget, err = checkVaultOpFields(opFields, false); err == nil {
			if vaultbinding.BindingOp(req.Operation).IsApp() {
				// An app approval names no vaults, so it relays none.
				if len(req.MemberIdentities) != 0 {
					err = errors.New("an app approval relays no member_identities")
				}
			} else {
				err = checkVaultMemberIdentities(req.Members, req.MemberIdentities)
			}
		}
		if err != nil {
			errorJSON(w, http.StatusBadRequest, err.Error())
			return
		}
		// What the wallet shows as the bound value.
		req.MeasurementDigest = opTarget
		if req.SuccessorHandle != "" && !deleteAfter {
			errorJSON(w, http.StatusBadRequest, "successor_handle is for delete_after only")
			return
		}
		pageSID := ""
		if req.Page != nil {
			claims, err := bearerClaims(r, iss)
			if err != nil {
				errorJSON(w, http.StatusUnauthorized, "unauthorized")
				return
			}
			sid, code, err := h.checkPageApproval(r, claims, req.Page.Origin, req.Operation, req.Handle)
			if err != nil {
				errorJSON(w, code, err.Error())
				return
			}
			pageSID = sid
		}
		if err := checkContextAppID(req.Operation, req.Handle, req.Context.AppID); err != nil {
			errorJSON(w, http.StatusBadRequest, err.Error())
			return
		}
		if c := req.Context; req.Operation == "reshare" &&
			!reshareContextFits(c.TargetMrenclave, c.TargetVaults, c.Threshold, c.Helpers, c.PublicKey) {
			errorJSON(w, http.StatusBadRequest, "reshare context field too long")
			return
		}
		// Clamp, don't collapse: an over-long request used to fall back to
		// the 120s default, so asking for MORE time silently gave you LESS
		// — and the approval expired while the human walked to their phone.
		// Saturate at the maximum instead; only an absent/invalid value
		// takes the default.
		ttl := req.TTLSeconds
		if ttl <= 0 {
			ttl = 120
		}
		if ttl > vaultApprovalMaxTTL {
			ttl = vaultApprovalMaxTTL
		}
		now := time.Now().Unix()
		exp := now + ttl
		// The owner answers within the usual window. A delete_after's token
		// then lives on, to be presented once the migration or rotation has
		// succeeded.
		pendingExp := exp
		if deleteAfter {
			// Only a delete beside a promote waits for anything, and that form
			// is a batch's. Here the successor is created, so it exists: the
			// token may outlive the tap by the ordinary limit, no more.
			if held := req.TTLSeconds; held > ttl && now+held > exp {
				exp = now + held
			}
		}
		// A genesis approval must not outlive the statement it approves: the
		// verifier would refuse it.
		if req.Operation == string(vaultbinding.BindAvGenesis) {
			if err := checkAvGenesisLifetime(req.Genesis, exp); err != nil {
				errorJSON(w, http.StatusBadRequest, err.Error())
				return
			}
		}

		// One page approval at a time per session, for as long as this one lives.
		if pageSID != "" {
			if err := h.claimPageApproval(pageSID, time.Unix(pendingExp, 0)); err != nil {
				errorJSON(w, http.StatusConflict, err.Error())
				return
			}
		}

		nb := make([]byte, 16)
		if _, err := rand.Read(nb); err != nil {
			errorJSON(w, http.StatusInternalServerError, "nonce generation failed")
			return
		}
		nonce := base64.RawURLEncoding.EncodeToString(nb)

		fields, binding, vaultOp, err := bindVaultOp(sub, opFields, opTarget, nonce, exp)
		if err != nil {
			errorJSON(w, http.StatusBadRequest, err.Error())
			return
		}
		boundFields := &fields

		creds, err := h.loadCredentials(sub)
		if err != nil || len(creds) == 0 {
			errorJSON(w, http.StatusNotFound, "no credentials for user")
			return
		}
		user := &idpUser{ID: []byte(sub), Name: sub, Credentials: creds}

		options, sessionData, err := h.webAuthn.BeginLogin(user)
		if err != nil {
			log.Printf("fido2/vault-approval/begin: %v", err)
			errorJSON(w, http.StatusInternalServerError, "begin failed")
			return
		}
		// Override the random challenge with the operation binding.
		options.Response.Challenge = protocol.URLEncodedBase64(binding[:])
		sessionData.Challenge = vaultOp

		h.challenges.put(vaultOp, &challengeEntry{
			sessionData: sessionData,
			user:        user,
			expiresAt:   time.Now().Add(5 * time.Minute),
			vaultApproval: &vaultApprovalMeta{
				sub:       sub,
				vaultOp:   vaultOp,
				nonce:     nonce,
				iat:       now,
				exp:       exp,
				audience:  aud,
				operation: req.Operation,
				handle:    req.Handle,
				asked: fmt.Sprintf("op %s, handle %q, vault_op %s; asked from %s",
					vaultOpName(req.Operation), logField(req.Handle), vaultOp, vaultRequester(r, iss)),
				holderID:   req.HolderID,
				holderHead: req.HolderHead,
			},
		})
		// Record the pending approval + push the owner's wallet, so the ceremony
		// can also be completed from the Privasys Wallet (its fido2 credential is
		// not a system passkey a browser can reach). The wallet fetches these exact
		// options from /pending and posts the assertion to /complete.
		optionsJS, _ := json.Marshal(options)
		pushRegistered := h.recordPendingAndPush(sub, vaultOp, optionsJS, vaultApprovalSummary{
			Operation:     req.Operation,
			Handle:        req.Handle,
			Measurement:   req.MeasurementDigest,
			PolicyVersion: req.PolicyVersion,
			Version:       req.Context.Version,
			Source:        req.Context.Source,
			KeyType:       req.Context.KeyType,
			Summary:       clipSummary(req.Context.Summary),
			AppID:         req.Context.AppID,
			VersionID:     req.Context.VersionID,
		}.withReshare(req.Operation, req.Context.TargetMrenclave, req.Context.TargetVaults,
			req.Context.Threshold, req.Context.Helpers, req.Context.PublicKey).
			withBinding(boundFields, req.MemberIdentities, req.NewPolicy).withCurrentPolicy(req.CurrentPolicy).
			withSuccessor(req.SuccessorHandle).withVaultRelease(req.Context.VaultRelease).withDocument(req.Document).withRecovery(req.Recovery).withGenesis(req.Genesis).
			withProfiles(req.Operation, req.Context.TargetProfile, req.Context.CurrentProfiles).
			withCurrentDocument(req.Operation, req.Context.CurrentDocument), pendingExp)
		// Log the REQUEST as well as the completion. Only /complete used to
		// log ("vault-approval issued"), which reads like a request being
		// created — so an operator watching the log could not tell an
		// approval that had succeeded from one that never arrived, and
		// mistook successful approvals for failures (2026-08-01).
		// Who asked, and for what, in full: an approval somebody tapped has to
		// be traceable to the session that requested it from this line alone.
		// It was not: with several tools able to ask one owner at once, an
		// approval taken for a different, expected one could only be traced
		// by reading around it (2026-11-25).
		log.Printf("fido2: vault-approval requested by %s (op %s, handle %q, binding %d, aud %s, vault_op %s, ttl %ds, push_registered=%t) from %s",
			sub, vaultOpName(req.Operation), logField(req.Handle), req.BindingVersion, aud, vaultOp, ttl, pushRegistered, vaultRequester(r, iss))
		// Return the WebAuthn options plus how the owner can actually approve.
		// `publicKey` stays at the top level so existing clients (the CLI and the
		// browser page) keep working; the extra keys are additive.
		out := map[string]interface{}{"publicKey": options.Response, "vault_op": vaultOp,
			"push_registered": pushRegistered, "approval_deeplink": walletDeepLink(vaultOp)}
		out["binding"] = boundFields
		writeJSON(w, out)
	}
}

// VaultApprovalComplete handles POST /fido2/vault-approval/complete?challenge=<vault_op>.
//
// Body: a standard WebAuthn AuthenticatorAssertionResponse. On success returns
// the operation-bound access token.
func (h *Handler) VaultApprovalComplete(iss *tokens.Issuer, audience string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		challenge := r.URL.Query().Get("challenge")
		// A holder approval is answered by the phone's approval key
		// (VaultApprovalHolderComplete), never by a passkey: its challenge is
		// left for that answer.
		entry, ok := h.challenges.popIf(challenge, func(e *challengeEntry) bool {
			return e.vaultApproval != nil && e.vaultApproval.holderID == ""
		})
		if !ok {
			errorJSON(w, http.StatusBadRequest, "challenge expired or not found")
			return
		}
		if _, err := h.webAuthn.FinishLogin(entry.user, *entry.sessionData, r); err != nil {
			log.Printf("fido2/vault-approval/complete: %v", err)
			errorJSON(w, http.StatusBadRequest, fmt.Sprintf("verification failed: %s", err))
			return
		}
		m := entry.vaultApproval
		aud := m.audience
		if aud == "" {
			aud = audience
		}
		appOwner, err := h.appOwnerClaim(m.sub, aud, m.operation, m.handle)
		if err != nil {
			log.Printf("fido2/vault-approval/complete: owner lookup: %v", err)
			errorJSON(w, http.StatusInternalServerError, "token issuance failed")
			return
		}
		tok, err := iss.IssueVaultApprovalToken(m.sub, aud, m.vaultOp, m.nonce, appOwner, m.iat, m.exp)
		if err != nil {
			log.Printf("fido2/vault-approval/complete: issue: %v", err)
			errorJSON(w, http.StatusInternalServerError, "token issuance failed")
			return
		}
		// Stash for browser-driven flows: when the ceremony ran in a browser page
		// (the CLI drove /begin but the page did /complete), the CLI collects the
		// token by polling GET /fido2/vault-approval/token. Owner-scoped + single-
		// use. Direct callers (e2e software authenticator) still read the response.
		h.vaultResults.put(m.vaultOp, m.sub, tok, m.exp)
		h.vaultPending.remove(m.vaultOp)
		// "approved" — this fires only after a verified assertion, so it is
		// the success line, and reads as one next to the /begin request log.
		push.CloseRequest(m.sub, vaultBadgeRequest(m.vaultOp))
		log.Printf("fido2: vault-approval APPROVED by %s (%s) completed from %s — token stashed", m.sub, m.asked, vaultPeer(r))
		writeJSON(w, map[string]interface{}{"access_token": tok, "expires_at": m.exp})
	}
}

// vaultApprovalAudience is the aud of an approval's token: the requested one,
// which must be a platform audience (each environment's vaults accept their
// own), or def when none is asked for. The token carries no roles, only the
// operation it approves, so a choice among the platform's own audiences gives
// the requester nothing the bound operation does not.
func vaultApprovalAudience(requested, def string) (string, error) {
	if requested == "" {
		return def, nil
	}
	if !tokens.IsPlatformAudience(requested) {
		return "", fmt.Errorf("audience %q is not a platform audience", requested)
	}
	return requested, nil
}

// bearerSubject verifies an `Authorization: Bearer` access token (signed by this
// IdP) and returns its `sub`.
// vaultBadgeRequest names a vault approval to the icon's count (push/badge.go):
// held in memory only, never sent.
func vaultBadgeRequest(vaultOp string) string { return "vault-approval:" + vaultOp }

// vaultBadgeExpiry is when a vault approval stops counting: its own expiry,
// or the longest a request lives when it names none.
func vaultBadgeExpiry(exp int64) time.Time {
	if exp > 0 {
		return time.Unix(exp, 0)
	}
	return time.Now().Add(5 * time.Minute)
}

// vaultOpName is the operation as the log names it: an empty one is a promote.
func vaultOpName(op string) string {
	if op == "" {
		return "promote"
	}
	return op
}

// vaultRequester says who sent a vault-approval request, for the log: the
// client and session its bearer names, and where it came from. It reads the
// bearer the handler has already accepted, and none of it is trusted for a
// decision. The address is the last hop of X-Forwarded-For, the one our own
// reverse proxy wrote. No token material is included.
func vaultRequester(r *http.Request, iss *tokens.Issuer) string {
	client, sid := "", ""
	if claims, err := iss.VerifyPlatformAccessToken(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")); err == nil {
		for _, k := range []string{"azp", "client_id"} {
			if v, _ := claims[k].(string); v != "" {
				client = v
				break
			}
		}
		sid, _ = claims["sid"].(string)
	}
	return fmt.Sprintf("client=%q sid=%q %s", logField(client), logField(sid), vaultPeer(r))
}

// vaultPeer says where a request came from, for the log: the last hop of
// X-Forwarded-For, the one our own reverse proxy wrote (else the peer), and
// the user agent. On the line that records an approval's outcome it shows
// whether the answer came from the owner's phone or from somewhere else.
func vaultPeer(r *http.Request) string {
	ip := r.RemoteAddr
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		ip = host
	}
	if fwd := r.Header.Get("X-Forwarded-For"); fwd != "" {
		parts := strings.Split(fwd, ",")
		if last := strings.TrimSpace(parts[len(parts)-1]); last != "" {
			ip = last
		}
	}
	return fmt.Sprintf("ip=%s ua=%q", logField(ip), logField(r.UserAgent()))
}

// logField makes a caller-supplied value safe to put on one log line: no
// control characters, and no more than a line's worth.
func logField(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
	if len(s) > 160 {
		s = s[:160] + "…"
	}
	return s
}

func bearerSubject(r *http.Request, iss *tokens.Issuer) (string, error) {
	auth := r.Header.Get("Authorization")
	if !strings.HasPrefix(auth, "Bearer ") {
		return "", fmt.Errorf("missing bearer token")
	}
	claims, err := iss.VerifyPlatformAccessToken(strings.TrimPrefix(auth, "Bearer "))
	if err != nil {
		return "", err
	}
	sub, _ := claims["sub"].(string)
	if sub == "" {
		return "", fmt.Errorf("token has no sub")
	}
	return sub, nil
}

// vaultApprovalPageRendered is the page in the site's design (internal/site).
var vaultApprovalPageRendered = site.Render(vaultApprovalPage)
