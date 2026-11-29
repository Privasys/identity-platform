// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

package fido2

// A holder approval: a key whose rule names the owner's holder record as its
// approver is approved by a signature of the owner's phone, made with that
// phone's approval key over the binding text, and checked by the vaults
// themselves against the record. privasys.id carries the request to the phone
// and the proof back, and its word is not needed.
//
//	POST /fido2/vault-approval/begin     with holder_id and holder_head (binding v2)
//	POST /fido2/vault-approval/holder-complete?challenge=<vault_op>  (the proof)
//	GET  /fido2/vault-approval/token?challenge=<vault_op>
//	    -> { holder_proof: {device_id, holder_head, nonce, exp, signature, statements: [{text, signature}]} }
//
// The challenge is the capability, as for a decline: whoever holds it can
// answer, and a wrong answer only fails at the vaults.

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"strings"

	"github.com/Privasys/idp/internal/push"
)

const (
	// holderStatementDomain is the first line of every holder record statement.
	holderStatementDomain = "privasys-holder-statement/v1\n"
	// The record tail a proof may carry: a few statements per holder per
	// year, each a few hundred bytes.
	holderMaxStatements     = 64
	holderMaxStatementBytes = 8 << 10
	// A DER ECDSA P-256 signature is at most 72 bytes.
	holderMaxSignatureBytes = 80
	// A statement is signed by a phone (DER ECDSA) or the root (64-byte
	// Ed25519), b64u.
	holderMaxStatementSigChars = 128
)

// holderStatement is one statement of the record tail a proof carries: its
// exact text and its signer's signature over it, b64u.
type holderStatement struct {
	Text      string `json:"text"`
	Signature string `json:"signature"`
}

// holderProof is what the phone answers and the caller hands to the vaults
// (formats §13.3).
type holderProof struct {
	DeviceID   string            `json:"device_id"`
	HolderHead string            `json:"holder_head"`
	Nonce      string            `json:"nonce"`
	Exp        int64             `json:"exp"`
	Signature  string            `json:"signature"`
	Statements []holderStatement `json:"statements,omitempty"`
}

// VaultApprovalHolderComplete handles POST
// /fido2/vault-approval/holder-complete?challenge=<vault_op>.
//
// Body: {"device_id", "signature", "statements"}. The holder head, nonce and
// expiry are the ones the request was opened with, so the phone cannot answer
// for anything else. On success the proof is kept for the caller's /token.
func (h *Handler) VaultApprovalHolderComplete() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		vaultOp := r.URL.Query().Get("challenge")
		var req struct {
			DeviceID   string            `json:"device_id"`
			Signature  string            `json:"signature"`
			Statements []holderStatement `json:"statements"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
			errorJSON(w, http.StatusBadRequest, "a JSON proof is required")
			return
		}
		if !vaultHex64.MatchString(req.DeviceID) {
			errorJSON(w, http.StatusBadRequest, "device_id must be 64 lowercase hex")
			return
		}
		sig, err := base64.RawURLEncoding.DecodeString(req.Signature)
		if err != nil || len(sig) == 0 || len(sig) > holderMaxSignatureBytes {
			errorJSON(w, http.StatusBadRequest, "signature must be a DER signature, base64url")
			return
		}
		if len(req.Statements) > holderMaxStatements {
			errorJSON(w, http.StatusBadRequest, "too many statements")
			return
		}
		for _, s := range req.Statements {
			if len(s.Text) > holderMaxStatementBytes || !strings.HasPrefix(s.Text, holderStatementDomain) ||
				s.Signature == "" || len(s.Signature) > holderMaxStatementSigChars {
				errorJSON(w, http.StatusBadRequest, "a statement is not a signed holder record statement")
				return
			}
		}
		entry, ok := h.challenges.popIf(vaultOp, func(e *challengeEntry) bool {
			return e.vaultApproval != nil && e.vaultApproval.holderID != ""
		})
		if vaultOp == "" || !ok {
			errorJSON(w, http.StatusNotFound, "no pending holder approval for this challenge")
			return
		}
		m := entry.vaultApproval
		proof, err := json.Marshal(holderProof{
			DeviceID:   req.DeviceID,
			HolderHead: m.holderHead,
			Nonce:      m.nonce,
			Exp:        m.exp,
			Signature:  req.Signature,
			Statements: req.Statements,
		})
		if err != nil {
			errorJSON(w, http.StatusInternalServerError, "internal error")
			return
		}
		h.vaultResults.putProof(m.vaultOp, m.sub, proof, m.exp)
		h.vaultPending.remove(m.vaultOp)
		push.CloseRequest(m.sub, vaultBadgeRequest(m.vaultOp))
		log.Printf("fido2: vault-approval APPROVED by holder %s, device %s (%s) completed from %s; proof stashed",
			m.holderID, req.DeviceID, m.asked, vaultPeer(r))
		writeJSON(w, map[string]string{"status": "approved"})
	}
}
