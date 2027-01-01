// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package recovery

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/Privasys/idp/internal/push"
	"io"
	"log"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/Privasys/idp/internal/pushseal"
	"github.com/Privasys/idp/internal/store"
	"github.com/Privasys/idp/internal/tokens"
)

// WalletSessionResolver resolves a short-lived wallet sessionToken to a user_id.
// Implemented by the fido2 package; injected to avoid an import cycle.
type WalletSessionResolver func(token string) (string, bool)

// Handler serves all recovery-related HTTP endpoints.
type Handler struct {
	db            *store.DB
	mailer        *Mailer
	issuer        *tokens.Issuer
	walletSession WalletSessionResolver

	identityChallenges *identityChallengeStore
	devices            *deviceState
	// endSessions ends the wallet sessions of removed passkeys;
	// sessionCredential names the passkey behind a wallet session.
	endSessions       func([]string)
	sessionCredential func(string) string
	// revokeSealedSessions ends every sealed browser session of an account
	// (internal/sessions): the sessions a removed or replaced phone approved
	// must not outlive it on their vouchers.
	revokeSealedSessions func(userID string)
	// holderKeysGone removes the F5 holder keys registered from the given
	// devices of an account (all of them when tags is nil) and queues their
	// status indices for revocation (internal/f5/holders).
	holderKeysGone func(userID string, tags []string)
	// tombstoneKey keys the credential tombstones a removed phone's
	// passkeys are recorded under (store.AddTombstones).
	tombstoneKey []byte
	// refusePlaintextPhrase refuses a recovery that sends the phrase itself
	// rather than its hash (see HandleBeginRecovery).
	refusePlaintextPhrase bool
}

// SetTombstoneKey wires the key credential tombstones are kept under, the
// same one account deletion uses, so a removed phone learns it was removed.
func (h *Handler) SetTombstoneKey(key []byte) { h.tombstoneKey = key }

// SetSealedSessionRevoker wires the sessions store's revoke-all, run when a
// phone is removed from an account and when a recovery completes.
func (h *Handler) SetSealedSessionRevoker(f func(userID string)) { h.revokeSealedSessions = f }

// SetHolderKeyRemover wires the removal of F5 holder keys with the devices
// they were registered from.
func (h *Handler) SetHolderKeyRemover(f func(userID string, tags []string)) { h.holderKeysGone = f }

// SetRefusePlaintextPhrase refuses a recovery that sends the phrase rather than
// its hash. Set once the wallet that sends the hash is the enforced minimum.
func (h *Handler) SetRefusePlaintextPhrase(refuse bool) { h.refusePlaintextPhrase = refuse }

// NewHandler creates a recovery handler.
func NewHandler(db *store.DB, mailer *Mailer, issuer *tokens.Issuer) *Handler {
	return &Handler{db: db, mailer: mailer, issuer: issuer, identityChallenges: newIdentityChallengeStore(), devices: newDeviceState()}
}

// SetWalletSessionResolver wires the fido2 wallet-session lookup into recovery auth.
func (h *Handler) SetWalletSessionResolver(r WalletSessionResolver) {
	h.walletSession = r
}

// --- Recovery phrase endpoints ---

// HandleRegeneratePhrase creates a new BIP39 recovery phrase, replacing any existing one.
// POST /recovery/phrase/regenerate  (wallet session)
func (h *Handler) HandleRegeneratePhrase(w http.ResponseWriter, r *http.Request) {
	userID := h.WalletSession(w, r)
	if userID == "" {
		return
	}

	phrase, err := GenerateRecoveryPhrase()
	if err != nil {
		http.Error(w, `{"error":"internal error"}`, http.StatusInternalServerError)
		return
	}

	if err := h.db.StoreRecoveryCodes(userID, []string{HashPhrase(phrase)}); err != nil {
		log.Printf("[recovery] store phrase error: %v", err)
		http.Error(w, `{"error":"internal error"}`, http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{
		"phrase":  phrase,
		"message": "Save this 24-word phrase securely. It will not be shown again.",
	})
}

// phraseHashShape is hex(sha256(normalised phrase)) — the only value a
// client-side-generated registration may carry.
var phraseHashShape = regexp.MustCompile(`^[0-9a-f]{64}$`)

// HandleRegisterPhraseHash registers a CLIENT-generated recovery phrase by
// its hash, replacing any existing phrase. The wallet mints the 24-word
// BIP39 phrase locally and sends only hex(sha256(normalised phrase)), so
// the plaintext never reaches the server — unlike the legacy regenerate
// endpoint, which mints server-side and returns the plaintext once. The
// server cannot verify entropy behind a hash; a client registering a weak
// phrase only weakens its own account, exactly as a leaked phrase would.
// POST /recovery/phrase/register  (wallet session)
func (h *Handler) HandleRegisterPhraseHash(w http.ResponseWriter, r *http.Request) {
	userID := h.WalletSession(w, r)
	if userID == "" {
		return
	}
	var req struct {
		PhraseHash string `json:"phrase_hash"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
		http.Error(w, `{"error":"invalid JSON body"}`, http.StatusBadRequest)
		return
	}
	if !phraseHashShape.MatchString(req.PhraseHash) {
		http.Error(w, `{"error":"phrase_hash must be 64 lowercase hex chars"}`, http.StatusBadRequest)
		return
	}
	if err := h.db.StoreRecoveryCodes(userID, []string{req.PhraseHash}); err != nil {
		log.Printf("[recovery] store phrase hash error: %v", err)
		http.Error(w, `{"error":"internal error"}`, http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"status": "stored", "has_phrase": true})
}

// HandlePhraseStatus returns whether the user has a recovery phrase set up.
// GET /recovery/phrase/status?user_id=...  (public — only exposes a boolean)
func (h *Handler) HandlePhraseStatus(w http.ResponseWriter, r *http.Request) {
	userID := r.URL.Query().Get("user_id")
	if userID == "" {
		// Fall back to bearer auth for backward compatibility.
		userID = h.WalletSession(w, r)
		if userID == "" {
			return
		}
	}

	count, err := h.db.HasRecoveryCodes(userID)
	if err != nil {
		http.Error(w, `{"error":"internal error"}`, http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{
		"has_phrase": count > 0,
		// Legacy field for old wallet builds — count is always 0 or 1 now.
		"has_codes":       count > 0,
		"remaining_codes": count,
	})
}

// HandleDeleteRecoveryCodes deactivates recovery codes (requires ≥1 accepted guardian).
// DELETE /recovery/codes  (wallet session)
func (h *Handler) HandleDeleteRecoveryCodes(w http.ResponseWriter, r *http.Request) {
	userID := h.WalletSession(w, r)
	if userID == "" {
		return
	}

	// Must have at least one accepted guardian to deactivate codes.
	accepted, _, err := h.db.GetAcceptedGuardianCount(userID)
	if err != nil {
		http.Error(w, `{"error":"internal error"}`, http.StatusInternalServerError)
		return
	}
	if accepted < 1 {
		http.Error(w, `{"error":"you must have at least one accepted guardian before deactivating recovery codes"}`, http.StatusBadRequest)
		return
	}

	if err := h.db.DeleteRecoveryCodes(userID); err != nil {
		http.Error(w, `{"error":"internal error"}`, http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.Write([]byte(`{"status":"deleted"}`))
}

// --- Recovery flow endpoints ---

// HandleBeginRecovery starts the recovery process with a BIP39 recovery phrase,
// proven by its hash. The phrase carries 256 bits of entropy; attempts are
// also limited per address.
//
//	POST /recovery/begin  { "phrase_hash": "<hex sha256 of the normalised phrase>" }
//
// The wallet sends the hash privasys.id already stores, never the phrase: the
// phrase's entropy derives the key of the holder's backup, so whoever sees the
// phrase can open it. Older wallets still send the phrase itself
// ("recovery_phrase", or the legacy "recovery_code") until the wallet that sends
// the hash is the enforced minimum; then SetRefusePlaintextPhrase(true) refuses
// them. Nothing from this request is ever logged.
func (h *Handler) HandleBeginRecovery(w http.ResponseWriter, r *http.Request) {
	var req struct {
		PhraseHash     string `json:"phrase_hash"`
		RecoveryPhrase string `json:"recovery_phrase"`
		RecoveryCode   string `json:"recovery_code"` // legacy alias
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
		http.Error(w, `{"error":"invalid request"}`, http.StatusBadRequest)
		return
	}
	phrase := req.RecoveryPhrase
	if phrase == "" {
		phrase = req.RecoveryCode
	}
	codeHash, refusal, msg := beginCredential(req.PhraseHash, phrase, h.refusePlaintextPhrase)
	if refusal != 0 {
		http.Error(w, msg, refusal)
		return
	}
	if !h.allow(w, r, "phrase-ip", clientIP(r), phraseAttemptsPerIP) {
		return
	}

	// --- Find user by recovery phrase ---
	userID, err := h.db.FindUserByRecoveryCode(codeHash)
	if err != nil {
		http.Error(w, `{"error":"invalid recovery phrase"}`, http.StatusBadRequest)
		return
	}

	// Check if guardians are required.
	acceptedGuardians, threshold, err := h.db.GetAcceptedGuardianCount(userID)
	if err != nil {
		log.Printf("[recovery] guardian check error: %v", err)
	}

	guardiansRequired := 0
	if acceptedGuardians > 0 && threshold > 0 {
		guardiansRequired = threshold
	}

	// Create recovery request.
	requestID := GenerateID()
	expiresAt := time.Now().Add(1 * time.Hour)
	if err := h.db.CreateRecoveryRequest(requestID, userID, guardiansRequired, expiresAt); err != nil {
		log.Printf("[recovery] create request error: %v", err)
		http.Error(w, `{"error":"internal error"}`, http.StatusInternalServerError)
		return
	}

	// Mark phrase as verified on the request.
	h.db.UpdateRecoveryCodeVerified(requestID)

	// If guardians required, notify them.
	if guardiansRequired > 0 {
		go h.notifyGuardians(userID)
	}

	status := "approved"
	if guardiansRequired > 0 {
		status = "awaiting_guardians"
	}

	// Describe the account the phrase matched. The NEXT call the client makes
	// deletes this account's credentials, and until now nothing told the holder
	// which account that would be: recovery finds it by phrase alone. Someone
	// holding phrases for two accounts recovered the wrong one twice.
	//
	// Best effort. A summary that cannot be built must not block a recovery,
	// since the holder may be locked out and this is only an aid to recognition.
	summary, err := h.db.GetRecoveryAccountSummary(userID)
	if err != nil {
		log.Printf("[recovery] account summary for %s…: %v", userID[:min(8, len(userID))], err)
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{
		"request_id":         requestID,
		"user_id":            userID,
		"status":             status,
		"guardians_required": guardiansRequired,
		"guardians_approved": 0,
		"expires_at":         expiresAt.UTC().Format(time.RFC3339),
		"account":            summary,
	})
}

// HandleRecoveryStatus checks the status of a recovery request.
// GET /recovery/status?request_id=...
func (h *Handler) HandleRecoveryStatus(w http.ResponseWriter, r *http.Request) {
	requestID := r.URL.Query().Get("request_id")
	if requestID == "" {
		http.Error(w, `{"error":"request_id is required"}`, http.StatusBadRequest)
		return
	}

	req, err := h.db.GetRecoveryRequest(requestID)
	if err != nil {
		http.Error(w, `{"error":"`+err.Error()+`"}`, http.StatusNotFound)
		return
	}

	status := req.Status
	if req.GuardiansRequired > 0 && req.GuardiansApproved >= req.GuardiansRequired {
		status = "approved"
	} else if req.GuardiansRequired > 0 {
		status = "awaiting_guardians"
	} else {
		status = "approved"
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{
		"request_id":         requestID,
		"status":             status,
		"guardians_required": req.GuardiansRequired,
		"guardians_approved": req.GuardiansApproved,
		"expires_at":         req.ExpiresAt.UTC().Format(time.RFC3339),
	})
}

// HandleCompleteRecovery completes recovery — revokes old credentials, allows FIDO2 re-registration.
// POST /recovery/complete  { "request_id": "..." }
func (h *Handler) HandleCompleteRecovery(w http.ResponseWriter, r *http.Request) {
	var req struct {
		RequestID string `json:"request_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.RequestID == "" {
		http.Error(w, `{"error":"request_id is required"}`, http.StatusBadRequest)
		return
	}

	rr, err := h.db.GetRecoveryRequest(req.RequestID)
	if err != nil {
		http.Error(w, `{"error":"`+err.Error()+`"}`, http.StatusNotFound)
		return
	}

	// Check all factors are satisfied.
	if !rr.CodeVerified {
		http.Error(w, `{"error":"recovery code must be verified"}`, http.StatusBadRequest)
		return
	}
	if rr.GuardiansRequired > 0 && rr.GuardiansApproved < rr.GuardiansRequired {
		http.Error(w, `{"error":"insufficient guardian approvals"}`, http.StatusBadRequest)
		return
	}

	// Execute recovery: revoke old credentials + codes + refresh tokens.
	if err := h.db.CompleteRecovery(req.RequestID, rr.UserID); err != nil {
		log.Printf("[recovery] complete error: %v", err)
		http.Error(w, `{"error":"internal error"}`, http.StatusInternalServerError)
		return
	}
	// The refresh tokens are gone, but a sealed browser session rebinds on
	// its voucher without one. End them too: the phone that approved them is
	// the one being replaced.
	if h.revokeSealedSessions != nil {
		h.revokeSealedSessions(rr.UserID)
	}
	// So do the F5 holder keys of the old phones: their credentials are
	// revoked at the verifier.
	if h.holderKeysGone != nil {
		h.holderKeysGone(rr.UserID, nil)
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{
		"status":  "completed",
		"user_id": rr.UserID,
		"message": "Account recovered. Register a new FIDO2 credential via /fido2/register/begin with user_id.",
	})
}

// --- Guardian endpoints ---

// HandleListGuardians returns the user's guardians.
// GET /guardians  (wallet session)
func (h *Handler) HandleListGuardians(w http.ResponseWriter, r *http.Request) {
	userID := h.WalletSession(w, r)
	if userID == "" {
		return
	}

	guardians, threshold, err := h.db.ListGuardians(userID)
	if err != nil {
		http.Error(w, `{"error":"internal error"}`, http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{
		"guardians": guardians,
		"threshold": threshold,
	})
}

// HandleInviteGuardianByEmail sends an email invitation with a deep link.
// POST /guardians/invite  { "guardian_email": "friend@example.com", "threshold": 2, "user_name": "Alice" }
func (h *Handler) HandleInviteGuardianByEmail(w http.ResponseWriter, r *http.Request) {
	userID := h.WalletSession(w, r)
	if userID == "" {
		return
	}

	var req struct {
		GuardianEmail string `json:"guardian_email"`
		Threshold     int    `json:"threshold"`
		UserName      string `json:"user_name"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.GuardianEmail == "" {
		http.Error(w, `{"error":"guardian_email is required"}`, http.StatusBadRequest)
		return
	}
	if req.Threshold < 1 {
		req.Threshold = 1
	}

	// Rate limit: max 10 invitations per user per day.
	count, err := h.db.GuardianInviteRateCheck(userID)
	if err != nil {
		log.Printf("[recovery] invite rate check error: %v", err)
	}
	if count >= 10 {
		http.Error(w, `{"error":"too many invitations today, try again tomorrow"}`, http.StatusTooManyRequests)
		return
	}

	// Create invitation with token.
	inviteToken := GenerateID()
	expiresAt := time.Now().Add(7 * 24 * time.Hour) // 7 days

	if err := h.db.CreateGuardianInvite(inviteToken, userID, expiresAt); err != nil {
		log.Printf("[recovery] create invite error: %v", err)
		http.Error(w, `{"error":"internal error"}`, http.StatusInternalServerError)
		return
	}

	// Sent INLINE, and the outcome reported.
	//
	// This used to be a goroutine that only logged, under a response that said
	// "guardian invitation email sent" whether or not it had been. For as long
	// as the mailer was unconfigured it also returned nil without sending
	// anything, so the claim was false for every invitation ever issued and
	// nobody could have known: not the inviter, not the guardian who never
	// received it, and not us.
	//
	// A failed email does NOT fail the invitation. The invite token is valid
	// either way and can be shared by hand, so the useful thing is to say which
	// happened rather than to throw the invitation away.
	emailSent := true
	if err := h.mailer.SendGuardianInvite(req.GuardianEmail, req.UserName, inviteToken); err != nil {
		log.Printf("[recovery] failed to send guardian invite email: %v", err)
		emailSent = false
	} else {
		log.Print("[recovery] guardian invitation email sent")
	}

	message := "guardian invitation email sent"
	if !emailSent {
		message = "invitation created, but the email could not be sent — share the invitation link instead"
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{
		"status":       "invited",
		"invite_token": inviteToken,
		"expires_at":   expiresAt.UTC().Format(time.RFC3339),
		"email_sent":   emailSent,
		"message":      message,
	})
}

// HandleAddGuardianByQR adds a guardian directly by user_id (from QR code scan).
// POST /guardians/add  { "guardian_id": "...", "threshold": 2 }
func (h *Handler) HandleAddGuardianByQR(w http.ResponseWriter, r *http.Request) {
	userID := h.WalletSession(w, r)
	if userID == "" {
		return
	}

	var req struct {
		GuardianID string `json:"guardian_id"`
		Threshold  int    `json:"threshold"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.GuardianID == "" {
		http.Error(w, `{"error":"guardian_id is required"}`, http.StatusBadRequest)
		return
	}
	if req.Threshold < 1 {
		req.Threshold = 1
	}

	// Cannot be your own guardian.
	if req.GuardianID == userID {
		http.Error(w, `{"error":"you cannot be your own guardian"}`, http.StatusBadRequest)
		return
	}

	if err := h.db.AddGuardian(userID, req.GuardianID, req.Threshold); err != nil {
		log.Printf("[recovery] add guardian error: %v", err)
		http.Error(w, `{"error":"internal error"}`, http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{
		"status":  "pending",
		"message": "guardian added, awaiting confirmation",
	})
}

// HandleAcceptGuardianInviteByToken accepts an email-based invitation using the invite token.
// POST /guardians/accept-invite  { "invite_token": "..." }  (the guardian's wallet session)
func (h *Handler) HandleAcceptGuardianInviteByToken(w http.ResponseWriter, r *http.Request) {
	guardianID := h.WalletSession(w, r)
	if guardianID == "" {
		return
	}

	var req struct {
		InviteToken string `json:"invite_token"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.InviteToken == "" {
		http.Error(w, `{"error":"invite_token is required"}`, http.StatusBadRequest)
		return
	}

	// Look up the invitation.
	inv, err := h.db.GetGuardianInvite(req.InviteToken)
	if err != nil {
		http.Error(w, `{"error":"`+err.Error()+`"}`, http.StatusBadRequest)
		return
	}

	// Cannot be your own guardian.
	if inv.UserID == guardianID {
		http.Error(w, `{"error":"you cannot be your own guardian"}`, http.StatusBadRequest)
		return
	}

	// Accept the invitation.
	if err := h.db.AcceptGuardianInvite(req.InviteToken, guardianID); err != nil {
		http.Error(w, `{"error":"`+err.Error()+`"}`, http.StatusBadRequest)
		return
	}

	// Also create the guardian relationship.
	threshold := 1 // Default; user can adjust threshold later.
	if err := h.db.AddGuardian(inv.UserID, guardianID, threshold); err != nil {
		log.Printf("[recovery] add guardian from invite error: %v", err)
	}
	// Auto-accept since the guardian explicitly accepted via invite link.
	h.db.RespondToGuardianInvite(inv.UserID, guardianID, true)

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{
		"status":  "accepted",
		"user_id": inv.UserID,
	})
}

// HandleRemoveGuardian removes a guardian.
// DELETE /guardians?guardian_id=...  (wallet session)
func (h *Handler) HandleRemoveGuardian(w http.ResponseWriter, r *http.Request) {
	userID := h.WalletSession(w, r)
	if userID == "" {
		return
	}

	guardianID := r.URL.Query().Get("guardian_id")
	if guardianID == "" {
		http.Error(w, `{"error":"guardian_id is required"}`, http.StatusBadRequest)
		return
	}

	if err := h.db.RemoveGuardian(userID, guardianID); err != nil {
		http.Error(w, `{"error":"internal error"}`, http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.Write([]byte(`{"status":"removed"}`))
}

// HandleRespondToGuardianInvite lets a guardian accept or decline a direct (QR-based) invitation.
// POST /guardians/respond  { "user_id": "...", "accept": true }  (the guardian's wallet session)
func (h *Handler) HandleRespondToGuardianInvite(w http.ResponseWriter, r *http.Request) {
	guardianID := h.WalletSession(w, r)
	if guardianID == "" {
		return
	}

	var req struct {
		UserID string `json:"user_id"`
		Accept bool   `json:"accept"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.UserID == "" {
		http.Error(w, `{"error":"user_id is required"}`, http.StatusBadRequest)
		return
	}

	if err := h.db.RespondToGuardianInvite(req.UserID, guardianID, req.Accept); err != nil {
		http.Error(w, `{"error":"`+err.Error()+`"}`, http.StatusBadRequest)
		return
	}

	status := "declined"
	if req.Accept {
		status = "accepted"
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"status": status})
}

// HandleApproveRecovery lets a guardian approve a recovery request.
// POST /guardians/approve  { "request_id": "..." }  (the guardian's wallet session)
func (h *Handler) HandleApproveRecovery(w http.ResponseWriter, r *http.Request) {
	guardianID := h.WalletSession(w, r)
	if guardianID == "" {
		return
	}

	var req struct {
		RequestID string `json:"request_id"`
		Approved  bool   `json:"approved"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.RequestID == "" {
		http.Error(w, `{"error":"request_id is required"}`, http.StatusBadRequest)
		return
	}

	if err := h.db.ApproveRecovery(req.RequestID, guardianID, req.Approved); err != nil {
		if errors.Is(err, store.ErrNotAGuardian) {
			http.Error(w, `{"error":"you are not a guardian of this account, or the request has closed"}`, http.StatusForbidden)
			return
		}
		log.Printf("[recovery] approve error: %v", err)
		http.Error(w, `{"error":"internal error"}`, http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"status": "recorded"})
}

// HandleListPendingGuardianInvites returns invitations addressed to the authenticated user.
// GET /guardians/invites  (wallet session)
func (h *Handler) HandleListPendingGuardianInvites(w http.ResponseWriter, r *http.Request) {
	guardianID := h.WalletSession(w, r)
	if guardianID == "" {
		return
	}

	invites, err := h.db.ListPendingGuardianInvites(guardianID)
	if err != nil {
		http.Error(w, `{"error":"internal error"}`, http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"invites": invites})
}

// HandleListRecoveryRequests returns active recovery requests for the authenticated guardian.
// GET /guardians/recovery-requests  (wallet session)
func (h *Handler) HandleListRecoveryRequests(w http.ResponseWriter, r *http.Request) {
	guardianID := h.WalletSession(w, r)
	if guardianID == "" {
		return
	}

	requests, err := h.db.ListActiveRecoveryRequests(guardianID)
	if err != nil {
		http.Error(w, `{"error":"internal error"}`, http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"requests": requests})
}

// HandleGetGuardianQR returns the user's QR code data for guardian identification.
// GET /guardians/qr  (wallet session)
func (h *Handler) HandleGetGuardianQR(w http.ResponseWriter, r *http.Request) {
	userID := h.WalletSession(w, r)
	if userID == "" {
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{
		"user_id": userID,
	})
}

// --- Device management endpoints ---

// HandleListDevices returns credentials/devices for the authenticated user.
// GET /devices  (wallet session)
func (h *Handler) HandleListDevices(w http.ResponseWriter, r *http.Request) {
	userID := h.WalletSession(w, r)
	if userID == "" {
		return
	}

	devices, err := h.db.ListCredentials(userID)
	if err != nil {
		http.Error(w, `{"error":"internal error"}`, http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"devices": devices})
}

// HandleRevokeDevice removes a specific credential.
// DELETE /devices?credential_id=...  (wallet session)
func (h *Handler) HandleRevokeDevice(w http.ResponseWriter, r *http.Request) {
	userID := h.WalletSession(w, r)
	if userID == "" {
		return
	}

	credID := r.URL.Query().Get("credential_id")
	if credID == "" {
		http.Error(w, `{"error":"credential_id is required"}`, http.StatusBadRequest)
		return
	}

	if err := h.db.RevokeCredential(userID, credID); err != nil {
		http.Error(w, `{"error":"internal error"}`, http.StatusInternalServerError)
		return
	}
	// Credential deletions are rare, destructive and were previously
	// silent, which made the 2026-08-22 incident needlessly hard to
	// reconstruct.
	log.Printf("[recovery] revoked credential %s… for user %s…", credID[:min(16, len(credID))], userID[:min(8, len(userID))])

	w.Header().Set("Content-Type", "application/json")
	w.Write([]byte(`{"status":"revoked"}`))
}

// HandleRegisterPushToken stores the wallet's Expo push token for this
// user, plus (optionally) the wallet's X25519 notification-sealing
// public key so app notifications can carry a sealed payload.
// POST /push-token  { "push_token": "ExponentPushToken[...]", "enc_pub": "<base64url 32B>" }
//
// A wallet with E2 also sends "xwing_pub": this phone's own X-Wing push key
// for this identity (base64url, 1216 bytes), with its device tag. From then on
// this target's payloads are sealed to that key alone (internal/pushseal).
func (h *Handler) HandleRegisterPushToken(w http.ResponseWriter, r *http.Request) {
	userID := h.WalletSession(w, r)
	if userID == "" {
		return
	}

	var req struct {
		PushToken string `json:"push_token"`
		EncPub    string `json:"enc_pub"`
		// XWingPub is this phone's X-Wing push key for this identity.
		XWingPub string `json:"xwing_pub"`
		// DeviceTag names this phone for this identity; with it, each phone
		// of a holder keeps its own target and all of them are notified.
		DeviceTag string `json:"device_tag"`
		// Badge says whether this device wants the number of things waiting
		// on its holder sent with its pushes. Absent means yes, and a wallet
		// that does not know the field keeps what the device last said.
		Badge *bool `json:"badge"`
		// BindPub is the key this device proves itself with, BindSig its
		// signature adding this identity to a token already bound to it, made
		// at IssuedAt (pushbind.go). A wallet that sends none registers as
		// before, unbound.
		BindPub  string `json:"bind_pub"`
		BindSig  string `json:"bind_sig"`
		IssuedAt int64  `json:"issued_at"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.PushToken == "" {
		http.Error(w, `{"error":"push_token is required"}`, http.StatusBadRequest)
		return
	}
	if req.DeviceTag != "" && !store.ValidDeviceTag(req.DeviceTag) {
		http.Error(w, `{"error":"invalid device_tag"}`, http.StatusBadRequest)
		return
	}
	// A push key belongs to one phone: it comes with that phone's tag, and
	// must be exactly an X-Wing public key.
	if req.XWingPub != "" && (req.DeviceTag == "" || !pushseal.ValidPublicKey(req.XWingPub)) {
		http.Error(w, `{"error":"xwing_pub must be a base64url X-Wing key, with a device_tag"}`, http.StatusBadRequest)
		return
	}
	// And to a real phone of this identity: one holding a passkey of it,
	// not revoked. A session cannot make up a phone to receive pushes on.
	if req.XWingPub != "" && !h.db.HasDeviceCredential(userID, req.DeviceTag) {
		http.Error(w, `{"error":"xwing_pub is for a phone holding a passkey of this identity"}`, http.StatusForbidden)
		return
	}

	if err := h.db.UpsertDevicePushTarget(userID, req.DeviceTag, req.PushToken, req.EncPub, req.XWingPub); err != nil {
		log.Printf("[push-token] upsert failed for %s…: %v", userID[:min(8, len(userID))], err)
		http.Error(w, `{"error":"internal error"}`, http.StatusInternalServerError)
		return
	}
	bound := h.bindRegistration(userID, req.PushToken, req.BindPub, req.BindSig, req.IssuedAt)
	// The device's own choice, so only a device that has shown the token is
	// its own may set it.
	if req.Badge != nil && bound {
		if err := h.db.SetPushBadge(req.PushToken, *req.Badge); err != nil {
			log.Printf("[push-token] badge setting: %v", err)
		}
	}

	w.Header().Set("Content-Type", "application/json")
	if bound {
		w.Write([]byte(`{"status":"ok","bound":true}`))
		return
	}
	w.Write([]byte(`{"status":"ok","bound":false}`))
}

// --- Helpers ---

// WalletSession names the account of the request's wallet session
// ("Bearer wallet:<token>", given by a passkey ceremony), and takes nothing
// else. It is what a route uses unless it has a caller with another bearer.
// On failure it answers the request and returns "".
func (h *Handler) WalletSession(w http.ResponseWriter, r *http.Request) string {
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer wallet:")
	if !ok || h.walletSession == nil {
		http.Error(w, `{"error":"a wallet session is required"}`, http.StatusUnauthorized)
		return ""
	}
	userID, ok := h.walletSession(token)
	if !ok || userID == "" {
		http.Error(w, `{"error":"invalid or expired wallet session"}`, http.StatusUnauthorized)
		return ""
	}
	forAccount(w, userID)
	return userID
}

// WalletSessionOrPlatformToken also takes a person's platform access token.
// Only for a route whose caller holds one and no wallet session: the lists and
// answers the wallet reads for its platform identity, the command line, and
// the account page. Never for a route that changes how an account is opened.
func (h *Handler) WalletSessionOrPlatformToken(w http.ResponseWriter, r *http.Request) string {
	auth := r.Header.Get("Authorization")
	if strings.HasPrefix(auth, "Bearer wallet:") {
		return h.WalletSession(w, r)
	}
	token, ok := strings.CutPrefix(auth, "Bearer ")
	if !ok || token == "" {
		http.Error(w, `{"error":"authorization required"}`, http.StatusUnauthorized)
		return ""
	}
	claims, err := h.issuer.VerifyPlatformAccessToken(token)
	if err != nil {
		http.Error(w, `{"error":"invalid token"}`, http.StatusUnauthorized)
		return ""
	}

	sub, ok := claims["sub"].(string)
	if !ok || sub == "" {
		http.Error(w, `{"error":"invalid token claims"}`, http.StatusUnauthorized)
		return ""
	}
	return sub
}

// notifyGuardians sends push notifications to all accepted guardians for a user.
func (h *Handler) notifyGuardians(userID string) {
	guardians, _, err := h.db.ListGuardians(userID)
	if err != nil {
		log.Printf("[recovery] list guardians error: %v", err)
		return
	}

	for _, g := range guardians {
		if g.Status != "accepted" {
			continue
		}
		pushTokens := h.db.GetPushTokens(g.GuardianID)
		if len(pushTokens) == 0 {
			log.Printf("[recovery] guardian %s has no push token — skipping notification", g.GuardianID)
			continue
		}
		for _, pushToken := range pushTokens {
			go h.sendGuardianPush(g.GuardianID, pushToken)
		}
	}
}

// sendGuardianPush sends a push notification to a guardian via Expo push service.
func (h *Handler) sendGuardianPush(guardianID, pushToken string) {
	if err := push.Notify(context.Background(), h.db, guardianID, push.Message{
		Token: pushToken,
		Title: "Recovery request",
		Body:  "Someone you protect needs your help to recover their account.",
		// The type and nothing else. This went out with the recovering
		// person's account id, in the clear, through Expo and Apple or
		// Google: a record, readable by every hop, that this guardian
		// protects that account. The wallet needs none of it, since it lists
		// what is waiting from /guardians/recovery-requests with the
		// guardian's own session.
		Data: map[string]string{
			"type": "recovery-request",
		},
	}); err != nil {
		log.Printf("[recovery] push to guardian %s failed: %v", guardianID, err)
		return
	}

	log.Printf("[recovery] push notification accepted for guardian %s", guardianID)
}

// phraseHashForm is the hash the wallet sends: hex SHA-256, lower case.
var phraseHashForm = regexp.MustCompile(`^[0-9a-f]{64}$`)

// beginCredential turns what a recovery sent into the hash recovery_codes is
// looked up by, or an HTTP status and body for a request to refuse. The hash
// and the phrase are exclusive: a request carrying both is refused, so it can
// never be unclear which one was checked.
func beginCredential(phraseHash, phrase string, refusePlaintext bool) (string, int, string) {
	switch {
	case phraseHash != "" && phrase != "":
		return "", http.StatusBadRequest, `{"error":"send phrase_hash only"}`
	case phraseHash != "":
		if !phraseHashForm.MatchString(phraseHash) {
			return "", http.StatusBadRequest, `{"error":"phrase_hash must be 64 lower-case hex characters"}`
		}
		return phraseHash, 0, ""
	case phrase != "":
		if refusePlaintext {
			return "", http.StatusBadRequest, `{"error":"update the wallet: the recovery phrase is no longer sent"}`
		}
		return HashPhrase(phrase), 0, ""
	default:
		return "", http.StatusBadRequest, `{"error":"phrase_hash is required"}`
	}
}
