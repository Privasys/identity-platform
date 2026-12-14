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
// An app's own approvals (app_policy, app_recovery) are on the same text with no vaults named (wire formats §16):
// an empty member set for them only, and never for a vault's operation. So is
// a key owner's statement that a vault group member was destroyed
// (member_destroyed, member_destroyed.go), which the runtime and the CLI check.
//
// Every approval privasys.id issues is on this text.

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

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

// appRecoveryHandle is a Drive tenant recovery's handle,
// app:<app id>:recover:<recovery id>, the recovery id a UUID.
var appRecoveryHandle = regexp.MustCompile(`^app:([A-Za-z0-9_-]{1,64}):recover:([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$`)

// appRecoveryMaxReasonBytes bounds the reason a recovery states.
const appRecoveryMaxReasonBytes = 500

// appRecovery is what a Drive tenant recovery grants, carried for the wallet
// to show. Its digest is the binding's target (wire formats §16.1); the reason
// enters only the digest, never a line of the binding.
type appRecovery struct {
	RecoveryID string `json:"recovery_id"`
	TenantID   string `json:"tenant_id"`
	GranteeSub string `json:"grantee_sub"`
	TTLSeconds int64  `json:"ttl_seconds"`
	Reason     string `json:"reason"`
}

// Target is hex SHA-256 of "privasys-drive-recovery/v2\n" recovery id "\n"
// tenant id "\n" grantee sub "\nread\n" ttl seconds "\n" reason.
func (r appRecovery) Target() (string, error) {
	for _, v := range []string{r.RecoveryID, r.TenantID, r.GranteeSub, r.Reason} {
		if v == "" || strings.ContainsAny(v, "\n\r") {
			return "", errors.New("recovery: every field is required, without line breaks")
		}
	}
	if len(r.Reason) > appRecoveryMaxReasonBytes || len(r.TenantID) > 128 || len(r.GranteeSub) > 256 {
		return "", errors.New("recovery: a field is too long")
	}
	if r.TTLSeconds <= 0 {
		return "", errors.New("recovery: ttl_seconds must be positive")
	}
	sum := sha256.Sum256([]byte("privasys-drive-recovery/v2\n" + r.RecoveryID + "\n" + r.TenantID + "\n" + r.GranteeSub +
		"\nread\n" + strconv.FormatInt(r.TTLSeconds, 10) + "\n" + r.Reason))
	return hex.EncodeToString(sum[:]), nil
}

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
	// Recovery, on an app_recovery, is what the recovery grants, carried for
	// the wallet to show; its digest must be the target.
	Recovery *appRecovery
	// Genesis, on an av_genesis, is the verifier's genesis statement, carried
	// for the wallet; its digest must be the target.
	Genesis json.RawMessage
}

// avGenesisMaxBytes bounds a genesis statement carried for the wallet.
const avGenesisMaxBytes = 16 << 10

// hasJSON reports whether a raw JSON field was sent with a value: absent and
// null are the same.
func hasJSON(v json.RawMessage) bool {
	return len(v) > 0 && string(v) != "null"
}

// checkAvGenesisStatement checks a genesis statement against its binding: a
// JSON object of at most avGenesisMaxBytes, naming handle as its app_id,
// naming as its members exactly the binding's members, whose digest
// SHA-256("privasys-av-genesis/v1\n" JCS(statement)) is target. The verifier
// and the wallet check the rest of its content.
func checkAvGenesisStatement(statement json.RawMessage, handle, target string, members []string) error {
	if len(statement) > avGenesisMaxBytes {
		return errors.New("genesis is too long")
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(statement, &fields); err != nil || fields == nil {
		return errors.New("genesis must be a JSON object")
	}
	var appID string
	if err := json.Unmarshal(fields["app_id"], &appID); err != nil || appID != handle {
		return errors.New("genesis app_id is not the handle")
	}
	// The vaults it creates keys on are the vaults the approval names: the
	// same member ids, each once, none more.
	var genesisMembers []struct {
		MemberID string `json:"member_id"`
	}
	if err := json.Unmarshal(fields["members"], &genesisMembers); err != nil || len(genesisMembers) != len(members) {
		return errors.New("genesis members are not the approval's members")
	}
	bound := make(map[string]bool, len(members))
	for _, m := range members {
		bound[m] = true
	}
	seen := make(map[string]bool, len(genesisMembers))
	for _, m := range genesisMembers {
		if !bound[m.MemberID] || seen[m.MemberID] {
			return errors.New("genesis members are not the approval's members")
		}
		seen[m.MemberID] = true
	}
	jcs, err := vaultbinding.CanonicalJSON(statement)
	if err != nil {
		return fmt.Errorf("genesis: %v", err)
	}
	sum := sha256.Sum256(append([]byte("privasys-av-genesis/v1\n"), jcs...))
	if hex.EncodeToString(sum[:]) != target {
		return errors.New("target is not the digest of genesis")
	}
	return nil
}

// checkAvGenesisLifetime refuses an approval that would expire after the
// checked genesis statement it approves (its exp, Unix seconds), which the
// verifier would refuse.
func checkAvGenesisLifetime(statement json.RawMessage, approvalExp int64) error {
	var g struct {
		Exp *int64 `json:"exp"`
	}
	if err := json.Unmarshal(statement, &g); err != nil || g.Exp == nil || *g.Exp < approvalExp {
		return errors.New("the approval would outlive the genesis")
	}
	return nil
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
	if f.Document != nil && f.Operation != string(vaultbinding.BindAppPolicy) && f.Operation != string(vaultbinding.BindMemberDestroyed) {
		return "", errors.New("document is for app_policy and member_destroyed only")
	}
	if hasJSON(f.Genesis) && f.Operation != string(vaultbinding.BindAvGenesis) {
		return "", errors.New("genesis is for av_genesis only")
	}
	if f.Recovery != nil && f.Operation != string(vaultbinding.BindAppRecovery) {
		return "", errors.New("recovery is for app_recovery only")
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
	case vaultbinding.BindPromote, vaultbinding.BindReshare, vaultbinding.BindRevokePending, vaultbinding.BindRetireTee:
		if !vaultHex64.MatchString(target) {
			return "", fmt.Errorf("target (64 lowercase hex) required for %s", f.Operation)
		}
	case vaultbinding.BindAvGenesis:
		// The verifier's genesis statement, by its digest. Nothing is
		// replaced, so there is no policy version. One approval each.
		if inBatch {
			return "", errors.New("av_genesis is one approval each")
		}
		if !vaultHex64.MatchString(target) {
			return "", fmt.Errorf("target (64 lowercase hex) required for %s", f.Operation)
		}
		if f.PolicyVersion != 0 {
			return "", errors.New("policy_version must be 0 for av_genesis")
		}
		// The verifier accepts the owner's passkey token only.
		if f.HolderID != "" || f.HolderHead != "" {
			return "", errors.New("av_genesis is approved by the owner's passkey, not a holder")
		}
		// The statement is required: the wallet shows what it creates and
		// recomputes the target from it. Checked here too, so that a caller
		// sending the wrong statement fails now, not on the phone.
		if !hasJSON(f.Genesis) {
			return "", errors.New("genesis (the verifier's genesis statement) required for av_genesis")
		}
		if err := checkAvGenesisStatement(f.Genesis, f.Handle, target, f.Members); err != nil {
			return "", err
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
		// One approval each (a batch retiring a build passes it as one: see
		// checkRetireBatch): what changes is shown against the policy it replaces.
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
		m := appPolicyHandle.FindStringSubmatch(f.Handle)
		if m == nil {
			return "", errors.New("app_policy handle must be app:<app id>:policy")
		}
		if !vaultHex64.MatchString(target) {
			return "", errors.New("target (the document's SHA-256, 64 lowercase hex) required for app_policy")
		}
		// The document is required: the owner approves what they can read,
		// never a digest alone (Security, 2026-12-01).
		if f.Document == nil {
			return "", errors.New("document (the policy document exactly as signed) required for app_policy")
		}
		if err := checkAppPolicyDocument(*f.Document, m[1], target, f.PolicyVersion); err != nil {
			return "", err
		}
	case vaultbinding.BindAppRecovery:
		// A Drive tenant recovery (wire formats §16.1): its target binds what
		// the recovery grants, settled with Drive. One approval each, and it
		// replaces no version.
		if inBatch {
			return "", errors.New("app_recovery is one approval each")
		}
		m := appRecoveryHandle.FindStringSubmatch(f.Handle)
		if m == nil {
			return "", errors.New("app_recovery handle must be app:<app id>:recover:<recovery id, a UUID>")
		}
		if f.PolicyVersion != 0 {
			return "", errors.New("policy_version must be 0 for app_recovery")
		}
		if !vaultHex64.MatchString(target) {
			return "", errors.New("target (64 lowercase hex) required for app_recovery")
		}
		// What the recovery grants is required, for the owner to read it.
		if f.Recovery == nil {
			return "", errors.New("recovery (what it grants) required for app_recovery")
		}
		if f.Recovery.RecoveryID != m[2] {
			return "", errors.New("recovery.recovery_id is not the handle's")
		}
		want, err := f.Recovery.Target()
		if err != nil {
			return "", err
		}
		if want != target {
			return "", errors.New("target is not the digest of recovery")
		}
	case vaultbinding.BindMemberDestroyed:
		// A key owner's statement about one member of a vault group (see
		// member_destroyed.go). One approval each, on the text the runtime
		// rebuilds: issuer 0, policy version 1, no holder.
		if inBatch {
			return "", errors.New("member_destroyed is one approval each")
		}
		m := memberDestroyedHandle.FindStringSubmatch(f.Handle)
		if m == nil {
			return "", errors.New("member_destroyed handle must be group:<group id>:member:<member id or unknown>")
		}
		if f.PolicyVersion != 1 {
			return "", errors.New("policy_version must be 1 for member_destroyed")
		}
		if f.IssuerIndex != 0 {
			return "", errors.New("issuer_index must be 0 for member_destroyed")
		}
		if f.HolderID != "" || f.HolderHead != "" {
			return "", errors.New("member_destroyed is the key owner's, never a holder's")
		}
		if !vaultHex64.MatchString(target) {
			return "", errors.New("target (the statement's SHA-256, 64 lowercase hex) required for member_destroyed")
		}
		// The statement is required: the owner approves what they can read.
		if f.Document == nil {
			return "", errors.New("document (the statement exactly as signed) required for member_destroyed")
		}
		if err := checkMemberDestroyedStatement(*f.Document, m[1], m[2], target, time.Now().Unix()); err != nil {
			return "", err
		}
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
	// Never nil: an app approval names no vaults, and the wallet needs that as
	// "members": [], never null (seen on the first live app_policy, 2026-12-01).
	members := append(make([]string, 0, len(f.Members)), f.Members...)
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
