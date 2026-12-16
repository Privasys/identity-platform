// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package fido2

// The fraud path of F5 revocation (design f5-verifier-proofs, section 7): a
// platform admin removes an account's holder keys, for every app or for one,
// which revokes every credential they hold at once. No verifier is involved.
//
//	POST /admin/holder-keys/deregister/begin    (Bearer: the admin's own token)
//	    {"user_id": "...", "client_id": "..." (optional), "reason": "..."}
//	    -> {"op", "live", "publicKey": WebAuthn options for the admin's passkeys}
//	POST /admin/holder-keys/deregister/complete?op=<op>   (the assertion)
//	    -> {"removed": n}
//
// Only a production platform admin may ask (privasys-platform:admin on a
// privasys-platform token), and only with a passkey assertion whose
// challenge is the operation: SHA-256 of
// "privasys-holder-deregister/v1\n" admin \n user_id \n client_id or "-" \n
// hex SHA-256(reason) \n nonce \n exp. It is single use and lasts 5 minutes.
// Each removal is written to the audit, which is never updated or deleted.

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/go-webauthn/webauthn/protocol"

	"github.com/Privasys/idp/internal/adminauth"
	"github.com/Privasys/idp/internal/caller"
	"github.com/Privasys/idp/internal/f5/holders"
	"github.com/Privasys/idp/internal/tokens"
)

const (
	holderDeregisterDomain = "privasys-holder-deregister/v1"
	holderDeregisterTTL    = 5 * time.Minute
	holderDeregisterRole   = tokens.PlatformAudience + ":admin"
	holderDeregisterReason = 500
)

// holderDeregisterMeta is the operation fixed at begin.
type holderDeregisterMeta struct {
	admin, userID, clientID, reason string
}

// platformAdmin is the account behind a production platform admin's own
// access token. Any other audience or role is refused.
func platformAdmin(r *http.Request, iss *tokens.Issuer) (string, error) {
	tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || tok == "" {
		return "", errors.New("missing bearer token")
	}
	claims, err := iss.VerifyAccessTokenFor(tok, func(aud string) bool { return aud == tokens.PlatformAudience })
	if err != nil {
		return "", err
	}
	admin := false
	if roles, ok := claims["roles"].([]interface{}); ok {
		for _, r := range roles {
			if s, _ := r.(string); s == holderDeregisterRole {
				admin = true
			}
		}
	}
	if !admin {
		return "", errors.New("not a platform admin")
	}
	account, _ := claims[tokens.ClaimPrivasysAccount].(string)
	if account == "" {
		account, _ = claims["sub"].(string)
	}
	if account == "" {
		return "", errors.New("the token names no account")
	}
	return account, nil
}

// checkDeregisterReason accepts 1 to 500 characters of text: line breaks,
// but no other control, format or bidirectional characters.
func checkDeregisterReason(s string) error {
	if strings.TrimSpace(s) == "" || !utf8.ValidString(s) || utf8.RuneCountInString(s) > holderDeregisterReason {
		return fmt.Errorf("reason must be 1 to %d characters of text", holderDeregisterReason)
	}
	for _, r := range s {
		if r == '\n' {
			continue
		}
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return errors.New("reason must not contain control or format characters")
		}
	}
	return nil
}

// holderDeregisterChallenge is the operation the admin's assertion signs.
func holderDeregisterChallenge(admin, userID, clientID, reason, nonce string, exp int64) [32]byte {
	if clientID == "" {
		clientID = "-"
	}
	rh := sha256.Sum256([]byte(reason))
	return sha256.Sum256([]byte(strings.Join([]string{holderDeregisterDomain, admin, userID, clientID,
		hex.EncodeToString(rh[:]), nonce, fmt.Sprint(exp)}, "\n")))
}

// HolderDeregisterBegin handles POST /admin/holder-keys/deregister/begin.
func (h *Handler) HolderDeregisterBegin(iss *tokens.Issuer, store *holders.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		admin, err := platformAdmin(r, iss)
		if err != nil {
			errorJSON(w, http.StatusUnauthorized, "a production platform admin's own token is required")
			return
		}
		// The operator record names who asked (adminauth.Record).
		adminauth.By(r.Context(), "platform admin "+admin)
		var req struct {
			UserID   string `json:"user_id"`
			ClientID string `json:"client_id"`
			Reason   string `json:"reason"`
		}
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil || req.UserID == "" || strings.ContainsAny(req.UserID+req.ClientID, "\n\r") {
			errorJSON(w, http.StatusBadRequest, "body must be {\"user_id\", \"client_id\" (optional), \"reason\"}")
			return
		}
		if err := checkDeregisterReason(req.Reason); err != nil {
			errorJSON(w, http.StatusBadRequest, err.Error())
			return
		}
		live, err := store.Live(req.UserID, req.ClientID)
		if err != nil {
			errorJSON(w, http.StatusInternalServerError, "the keys could not be counted")
			return
		}
		creds, err := h.loadCredentials(admin)
		if err != nil || len(creds) == 0 {
			errorJSON(w, http.StatusForbidden, "the admin has no passkey")
			return
		}
		var nb [16]byte
		if _, err := rand.Read(nb[:]); err != nil {
			errorJSON(w, http.StatusInternalServerError, "nonce generation failed")
			return
		}
		exp := time.Now().Add(holderDeregisterTTL).Unix()
		digest := holderDeregisterChallenge(admin, req.UserID, req.ClientID, req.Reason,
			base64.RawURLEncoding.EncodeToString(nb[:]), exp)
		op := base64.RawURLEncoding.EncodeToString(digest[:])
		user := &idpUser{ID: []byte(admin), Name: admin, Credentials: creds}
		options, sessionData, err := h.webAuthn.BeginLogin(user)
		if err != nil {
			log.Printf("holder-keys/deregister/begin: %v", err)
			errorJSON(w, http.StatusInternalServerError, "begin failed")
			return
		}
		options.Response.Challenge = protocol.URLEncodedBase64(digest[:])
		sessionData.Challenge = op
		h.challenges.put(op, &challengeEntry{
			sessionData: sessionData,
			user:        user,
			expiresAt:   time.Unix(exp, 0),
			holderDeregister: &holderDeregisterMeta{
				admin: admin, userID: req.UserID, clientID: req.ClientID, reason: req.Reason,
			},
		})
		log.Printf("holder-keys/deregister: asked by admin %s for account %s, app %q (%d live) from %s",
			admin, logField(req.UserID), logField(req.ClientID), live, caller.Address(r))
		writeJSON(w, map[string]interface{}{"op": op, "live": live, "publicKey": options.Response})
	}
}

// HolderDeregisterComplete handles POST /admin/holder-keys/deregister/complete.
func (h *Handler) HolderDeregisterComplete(store *holders.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		op := r.URL.Query().Get("op")
		entry, ok := h.challenges.popIf(op, func(e *challengeEntry) bool { return e.holderDeregister != nil })
		if !ok || time.Now().After(entry.expiresAt) {
			errorJSON(w, http.StatusBadRequest, "the operation expired or is not known")
			return
		}
		if _, err := h.webAuthn.FinishLogin(entry.user, *entry.sessionData, r); err != nil {
			log.Printf("holder-keys/deregister/complete: %v", err)
			errorJSON(w, http.StatusBadRequest, "the passkey assertion did not verify")
			return
		}
		m := entry.holderDeregister
		adminauth.By(r.Context(), "platform admin "+m.admin+" (passkey)")
		n, err := store.Deregister(holders.Deregistration{
			Admin: m.admin, UserID: m.userID, ClientID: m.clientID, Reason: m.reason, Address: caller.Address(r),
		})
		if err != nil {
			log.Printf("holder-keys/deregister/complete: %v", err)
			errorJSON(w, http.StatusInternalServerError, "the keys could not be removed; ask again")
			return
		}
		log.Printf("holder-keys/deregister: admin %s removed %d holder keys of account %s, app %q",
			m.admin, n, logField(m.userID), logField(m.clientID))
		writeJSON(w, map[string]int{"removed": n})
	}
}
