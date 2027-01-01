// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

package recovery

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"strings"

	"github.com/Privasys/idp/internal/store"
)

// Holder record mailbox (plan wallet-signed-authority §5 item 1, step 3).
//
// A pinned wallet holder's phones leave their holder record here after every
// change; the caller that puts it on the vaults (the CLI, as the same account)
// reads it before an operation. Both sides authenticate as the account: the
// wallet with its session, the CLI with its platform token. The statements are
// signed by the holder's root or phones and checked by every vault, so this
// mailbox can withhold one but never forge one; it checks only their shape.

const (
	holderStatementDomain = "privasys-holder-statement/v1\n"
	// The vault's own bound on a statement's text.
	maxHolderStatementBytes = 64 * 1024
	// A signature is base64url: Ed25519 is 86 characters, DER ECDSA at most 96.
	maxHolderSignatureChars = 128
	// Statements in one write; a phone sends what changed, a recovery a few.
	maxHolderStatementsPerPut = 64
)

var (
	holderIDShape   = regexp.MustCompile(`^[0-9a-f]{64}$`)
	signatureShape  = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
	errHolderRecord = errors.New("holder record")
)

type holderRecordBody struct {
	HolderID   string                  `json:"holder_id"`
	Statements []store.HolderStatement `json:"statements"`
}

// checkHolderStatements refuses what is not a statement of this holder in shape.
func checkHolderStatements(holderID string, statements []store.HolderStatement) error {
	if len(statements) == 0 || len(statements) > maxHolderStatementsPerPut {
		return errHolderRecord
	}
	prefix := holderStatementDomain + holderID + "\n"
	for _, s := range statements {
		if len(s.Text) > maxHolderStatementBytes || !strings.HasPrefix(s.Text, prefix) {
			return errHolderRecord
		}
		if s.Signature == "" || len(s.Signature) > maxHolderSignatureChars || !signatureShape.MatchString(s.Signature) {
			return errHolderRecord
		}
	}
	return nil
}

// HandlePutHolderRecord adds statements to the caller's copy of a holder's record.
// PUT /recovery/holder-record  (wallet session or platform token)
// Body: {"holder_id": "<hex>", "statements": [{"text": "...", "signature": "<b64u>"}]}
func (h *Handler) HandlePutHolderRecord(w http.ResponseWriter, r *http.Request) {
	userID := h.WalletSessionOrPlatformToken(w, r)
	if userID == "" {
		return
	}
	var req holderRecordBody
	limit := int64(maxHolderStatementsPerPut*(maxHolderStatementBytes+maxHolderSignatureChars) + 4096)
	if err := json.NewDecoder(io.LimitReader(r.Body, limit)).Decode(&req); err != nil {
		writeJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	if !holderIDShape.MatchString(req.HolderID) {
		writeJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "holder_id must be 64 lowercase hex digits"})
		return
	}
	if checkHolderStatements(req.HolderID, req.Statements) != nil {
		writeJSONStatus(w, http.StatusBadRequest, map[string]string{
			"error": "statements must be 1 to 64 statements of this holder, each a text of at most 64 KiB and a base64url signature",
		})
		return
	}
	held, err := h.db.MergeHolderStatements(userID, req.HolderID, req.Statements)
	if errors.Is(err, store.ErrHolderRecordFull) {
		writeJSONStatus(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "the holder record is full"})
		return
	}
	if err != nil {
		writeJSONStatus(w, http.StatusInternalServerError, map[string]string{"error": "failed to store the holder record"})
		return
	}
	writeJSONStatus(w, http.StatusOK, map[string]any{"holder_id": req.HolderID, "count": len(held)})
}

// HandleGetHolderRecord returns the caller's copy of a holder's record, 404 when none.
// GET /recovery/holder-record?holder_id=<hex>  (wallet session or platform token)
func (h *Handler) HandleGetHolderRecord(w http.ResponseWriter, r *http.Request) {
	userID := h.WalletSessionOrPlatformToken(w, r)
	if userID == "" {
		return
	}
	holderID := r.URL.Query().Get("holder_id")
	if !holderIDShape.MatchString(holderID) {
		writeJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "holder_id must be 64 lowercase hex digits"})
		return
	}
	held, err := h.db.HolderStatements(userID, holderID)
	if err != nil {
		writeJSONStatus(w, http.StatusInternalServerError, map[string]string{"error": "failed to load the holder record"})
		return
	}
	if len(held) == 0 {
		writeJSONStatus(w, http.StatusNotFound, map[string]string{"error": "no holder record stored"})
		return
	}
	writeJSONStatus(w, http.StatusOK, holderRecordBody{HolderID: holderID, Statements: held})
}
