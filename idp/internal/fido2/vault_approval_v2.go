// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

package fido2

// Vault approvals on binding v2.
//
// A v2 approval names the vaults it is for (their member ids), so one made
// for a constellation cannot be spent on another, and it binds policy updates
// and deletes to their content. The caller sends the operation's fields; this
// adds who approves, a nonce and an expiry, and returns the fields, never a
// digest to trust: the caller and the wallet each rebuild the text.
//
// An app's own approvals (app_policy; app_recovery once its target is settled
// with Drive) are on the same text with no vaults named (wire formats §16):
// an empty member set for them only, and never for a vault's operation.
//
// v1 requests (no binding_version, or 1) are for app-policy and app-recovery
// only, until their callers move (wire formats §16.4, condition 6).

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"

	"github.com/Privasys/idp/internal/vaultbinding"
)

const (
	// vaultV2MaxMembers bounds a constellation named in one approval.
	vaultV2MaxMembers = 16
	// vaultV2MaxPolicyBytes bounds a new policy carried for update_policy.
	vaultV2MaxPolicyBytes = 64 << 10
	// vaultV2DeleteAfterDefaultTTL is a delete_after's lifetime when the
	// caller names none: long enough for an ordinary migration, far below the
	// vault's cap.
	vaultV2DeleteAfterDefaultTTL = int64(3600)
)

var vaultHex64 = regexp.MustCompile(`^[0-9a-f]{64}$`)

// appPolicyHandle is an app policy's handle, app:<app id>:policy.
var appPolicyHandle = regexp.MustCompile(`^app:([A-Za-z0-9_-]{1,64}):policy$`)

// vaultV2MaxDocumentBytes bounds an app policy document carried for the wallet.
const vaultV2MaxDocumentBytes = 64 << 10

// vaultV2Fields is what a caller sends for one v2 operation.
type vaultV2Fields struct {
	Operation     string
	Handle        string
	Target        string // "-" or "" when the operation binds nothing more, or it is computed here
	PolicyVersion uint64
	Members       []string
	IssuerIndex   uint32
	NewPolicy     json.RawMessage // update_policy and update_policy_from
	// CurrentPolicy, on an update_policy_from, is the policy being replaced,
	// as the vault's GetPolicy returns it.
	CurrentPolicy json.RawMessage
	TTLSeconds    int64 // delete_after only
	// SuccessorHandle, on a delete_after, names a successor that is created
	// (a migration or a rotation), not promoted. The target is then computed
	// here, and the delete needs no promote beside it.
	SuccessorHandle string
	// HolderID and HolderHead make the approval a holder's: the approver is
	// the holder, at the record head the caller read from the vaults, and the
	// owner's phone signs the text itself. Both empty for an issuer approval.
	HolderID   string
	HolderHead string
	// Document, on an app_policy, is the policy document exactly as signed,
	// carried for the wallet to show; its digest must be the target.
	Document *string
}

// checkHolderFields accepts both holder fields as lowercase hex digests, or
// neither.
func checkHolderFields(id, head string) error {
	if id == "" && head == "" {
		return nil
	}
	if !vaultHex64.MatchString(id) || !vaultHex64.MatchString(head) {
		return errors.New("holder_id and holder_head must both be 64 lowercase hex")
	}
	return nil
}

// vaultBindingFields is the binding as it is returned and shown: every field
// of the text, so the receiver rebuilds it.
type vaultBindingFields struct {
	Members       []string `json:"members"`
	Op            string   `json:"op"`
	Handle        string   `json:"handle"`
	Target        string   `json:"target"`
	PolicyVersion uint64   `json:"policy_version"`
	Approver      string   `json:"approver"`
	HolderHead    string   `json:"holder_head"`
	Nonce         string   `json:"nonce"`
	Exp           int64    `json:"exp"`
}

// checkVaultV2Fields validates one operation's fields and returns its target
// as it stands in the binding ("" for none). inBatch allows delete_after,
// which exists only beside its successor's promote or creation.
func checkVaultV2Fields(f vaultV2Fields, inBatch bool) (string, error) {
	if f.Handle == "" || len(f.Handle) > vaultBatchMaxHandleBytes {
		return "", errors.New("handle required")
	}
	app := vaultbinding.BindingOp(f.Operation).IsApp()
	if app && len(f.Members) != 0 {
		return "", errors.New("an app approval names no members")
	}
	if !app && (len(f.Members) == 0 || len(f.Members) > vaultV2MaxMembers) {
		return "", errors.New("members required")
	}
	if f.Document != nil && f.Operation != string(vaultbinding.BindAppPolicy) {
		return "", errors.New("document is for app_policy only")
	}
	target := f.Target
	if target == "-" {
		target = ""
	}
	hasPolicy := len(f.NewPolicy) > 0 && string(f.NewPolicy) != "null"
	policyOp := f.Operation == string(vaultbinding.BindUpdatePolicy) || f.Operation == string(vaultbinding.BindUpdatePolicyFrom) ||
		f.Operation == string(vaultbinding.BindCreate)
	if hasPolicy && !policyOp {
		return "", errors.New("new_policy is for create, update_policy and update_policy_from only")
	}
	hasCurrent := len(f.CurrentPolicy) > 0 && string(f.CurrentPolicy) != "null"
	if hasCurrent && f.Operation != string(vaultbinding.BindUpdatePolicyFrom) {
		return "", errors.New("current_policy is for update_policy_from only")
	}
	if f.TTLSeconds != 0 && f.Operation != string(vaultbinding.BindDeleteAfter) {
		return "", errors.New("ttl_seconds on an entry is for delete_after only")
	}
	switch vaultbinding.BindingOp(f.Operation) {
	case vaultbinding.BindPromote, vaultbinding.BindReshare, vaultbinding.BindRevokePending:
		if !vaultHex64.MatchString(target) {
			return "", fmt.Errorf("target (64 lowercase hex) required for %s", f.Operation)
		}
	case vaultbinding.BindExport, vaultbinding.BindDelete:
		// A sealed export (a recipient digest as the target) arrives with the
		// wallet copy; until then export goes to the caller and binds nothing.
		if target != "" {
			return "", fmt.Errorf("%s takes no target", f.Operation)
		}
	case vaultbinding.BindCreate:
		// A key created under an owner's approval: bound to the policy it is
		// born with. One approval each, and it has no version yet.
		if inBatch {
			return "", errors.New("create is one approval each")
		}
		if f.PolicyVersion != 0 {
			return "", errors.New("policy_version must be 0 for create")
		}
		if !hasPolicy || len(f.NewPolicy) > vaultV2MaxPolicyBytes {
			return "", errors.New("new_policy required for create")
		}
		pd, err := vaultbinding.PolicyDigestJSON(f.NewPolicy)
		if err != nil {
			return "", fmt.Errorf("new_policy: %v", err)
		}
		if pd != target {
			return "", errors.New("target is not the digest of new_policy")
		}
	case vaultbinding.BindUpdatePolicy:
		if !hasPolicy || len(f.NewPolicy) > vaultV2MaxPolicyBytes {
			return "", errors.New("new_policy required for update_policy")
		}
		pd, err := vaultbinding.PolicyDigestJSON(f.NewPolicy)
		if err != nil {
			return "", fmt.Errorf("new_policy: %v", err)
		}
		if pd != target {
			return "", errors.New("target is not the digest of new_policy")
		}
	case vaultbinding.BindUpdatePolicyFrom:
		// One approval each: what changes is shown against the policy it
		// replaces, and that is read one key at a time.
		if inBatch {
			return "", errors.New("update_policy_from is one approval each")
		}
		if !hasPolicy || len(f.NewPolicy) > vaultV2MaxPolicyBytes || !hasCurrent || len(f.CurrentPolicy) > vaultV2MaxPolicyBytes {
			return "", errors.New("new_policy and current_policy required for update_policy_from")
		}
		newPD, err := vaultbinding.PolicyDigestJSON(f.NewPolicy)
		if err != nil {
			return "", fmt.Errorf("new_policy: %v", err)
		}
		currentPD, err := vaultbinding.PolicyDigestJSON(f.CurrentPolicy)
		if err != nil {
			return "", fmt.Errorf("current_policy: %v", err)
		}
		want, err := vaultbinding.UpdatePolicyFromTarget(currentPD, newPD)
		if err != nil {
			return "", err
		}
		if target != "" && target != want {
			return "", errors.New("target is not the update_policy_from target of the two policies")
		}
		return want, nil
	case vaultbinding.BindDeleteAfter:
		if f.TTLSeconds < 0 || f.TTLSeconds > vaultbinding.DeleteAfterMaxTTLSeconds {
			return "", errors.New("ttl_seconds out of range for delete_after")
		}
		if f.SuccessorHandle != "" {
			// A created successor: the old key goes once that key exists.
			// That successor exists already when the delete is asked for (a
			// migration or a rotation creates it first), so nothing waits:
			// the approval lives no longer than any other.
			if f.TTLSeconds > vaultbinding.BindingMaxTTLSeconds {
				return "", errors.New("ttl_seconds out of range for a delete_after with successor_handle")
			}
			if f.SuccessorHandle == f.Handle || len(f.SuccessorHandle) > vaultBatchMaxHandleBytes {
				return "", errors.New("successor_handle must name another key")
			}
			want, err := vaultbinding.DeleteAfterTarget(f.SuccessorHandle, "")
			if err != nil {
				return "", err
			}
			if target != "" && target != want {
				return "", errors.New("target is not the delete_after target of successor_handle")
			}
			return want, nil
		}
		// A promoted successor: only beside that promote, in a batch.
		if !inBatch {
			return "", errors.New("delete_after needs successor_handle, or its successor's promote in a batch")
		}
		if !vaultHex64.MatchString(target) {
			return "", errors.New("target (64 lowercase hex) required for delete_after")
		}
	case vaultbinding.BindAppPolicy:
		if inBatch {
			return "", errors.New("app_policy is one approval each")
		}
		m := appPolicyHandle.FindStringSubmatch(f.Handle)
		if m == nil {
			return "", errors.New("app_policy handle must be app:<app id>:policy")
		}
		if !vaultHex64.MatchString(target) {
			return "", errors.New("target (the document's SHA-256, 64 lowercase hex) required for app_policy")
		}
		if f.Document != nil {
			if err := checkAppPolicyDocument(*f.Document, m[1], target, f.PolicyVersion); err != nil {
				return "", err
			}
		}
	case vaultbinding.BindAppRecovery:
		// Its target is being settled with Drive (wire formats §16.4,
		// condition 4): until then a recovery stays on v1.
		return "", errors.New("app_recovery is not on binding v2 yet")
	default:
		return "", errors.New("unknown operation")
	}
	return target, nil
}

// checkAppPolicyDocument checks a document carried for the wallet is the one
// the binding names: its bytes hash to the target, and it is this app's at
// this seq.
func checkAppPolicyDocument(doc, appID, target string, seq uint64) error {
	if doc == "" || len(doc) > vaultV2MaxDocumentBytes {
		return errors.New("document must be the policy document, at most 64 KiB")
	}
	sum := sha256.Sum256([]byte(doc))
	if hex.EncodeToString(sum[:]) != target {
		return errors.New("target is not the SHA-256 of document")
	}
	var head struct {
		AppID string  `json:"app_id"`
		Seq   *uint64 `json:"seq"`
	}
	if err := json.Unmarshal([]byte(doc), &head); err != nil {
		return errors.New("document is not JSON")
	}
	if head.AppID != appID || head.Seq == nil || *head.Seq != seq {
		return errors.New("document is not this app's policy at policy_version")
	}
	return nil
}

// checkVaultMemberIdentities checks the relayed vault identities agree with
// themselves and cover exactly the members named. It authenticates nothing:
// the wallet verifies each quote. It only keeps a caller from naming members
// it has shown no identity for.
func checkVaultMemberIdentities(members []string, ids []vaultbinding.VaultIdentity) error {
	if len(ids) == 0 {
		return errors.New("member_identities required")
	}
	have := map[string]bool{}
	for _, id := range ids {
		if err := id.CheckConsistent(); err != nil {
			return err
		}
		have[id.MemberID] = true
	}
	for _, m := range members {
		if !have[m] {
			return fmt.Errorf("no identity for member %s", m)
		}
	}
	return nil
}

// bindVaultV2 builds the binding for one checked operation and returns it
// with its digest (the WebAuthn challenge) and vault_op.
func bindVaultV2(sub string, f vaultV2Fields, target, nonce string, exp int64) (vaultBindingFields, [32]byte, string, error) {
	b := vaultbinding.BindingV2{
		Members:       f.Members,
		Op:            vaultbinding.BindingOp(f.Operation),
		Handle:        f.Handle,
		Target:        target,
		PolicyVersion: f.PolicyVersion,
		Approver:      vaultbinding.OidcApprover(f.IssuerIndex, sub),
		Nonce:         nonce,
		Exp:           exp,
	}
	if f.HolderID != "" {
		b.Approver, b.HolderHead = f.HolderID, f.HolderHead
	}
	text, err := b.Text()
	if err != nil {
		return vaultBindingFields{}, [32]byte{}, "", err
	}
	sum := sha256.Sum256([]byte(text))
	members := append([]string(nil), f.Members...)
	sort.Strings(members)
	fields := vaultBindingFields{
		Members:       members,
		Op:            f.Operation,
		Handle:        f.Handle,
		Target:        dashIfEmpty(target),
		PolicyVersion: f.PolicyVersion,
		Approver:      b.Approver,
		HolderHead:    dashIfEmpty(b.HolderHead),
		Nonce:         nonce,
		Exp:           exp,
	}
	return fields, sum, base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

func dashIfEmpty(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
