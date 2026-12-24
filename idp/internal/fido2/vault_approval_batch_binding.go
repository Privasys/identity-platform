// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

package fido2

// A batch whose entries are approval binding operations on keys owned through an
// issuer: one tap, one token per entry.
//
// The batch id is unchanged (computeVaultBatchBinding): the batch text
// (privasys-vault-approval-batch-v1), over each entry's vault_op. A vault never sees it; each vault sees only
// its entry's token.
//
// A batch may hold a delete_after: the delete of the old key of a migrate
// or upgrade, approved in the same tap as its successor's promote, and good
// for longer than the batch so it can be presented once the migrate or
// upgrade has succeeded. It is accepted only beside that promote.
//
// A batch may instead hold app policies (wire formats §16.6): each entry its
// own text with no vaults named and its own document, possibly of different
// apps. A batch is either about apps or about keys, never both, and an app's
// recovery is never batched.
//
// A batch may also retire one TEE profile from each of several keys (an old
// build retired from all the keys of one app, in one tap). Such a batch holds
// retire_tee and update_policy_from entries only (the update narrows a key
// whose policy names the build by its measurement, bound to the policy it
// replaces; the wallet checks it narrows). update_policy_from is batched
// nowhere else, and a plain update_policy never sits beside a retire_tee.
// every handle belongs to the same app, apps.privasys.org/<app id>/..., and
// each entry expires with the batch.

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/Privasys/idp/internal/vaultbinding"
)

// validateVaultBatchEntries checks a requested batch and returns its entries in
// canonical order. Export and plain delete stay one approval each.
func validateVaultBatchEntries(label string, entries []vaultBatchEntry, ids []vaultbinding.VaultIdentity) ([]vaultBatchEntry, error) {
	if err := validateVaultBatchLabel(label, len(entries)); err != nil {
		return nil, err
	}
	out := make([]vaultBatchEntry, len(entries))
	copy(out, entries)
	seen := make(map[string]bool, len(out))
	apps, documents, retires := 0, 0, 0
	successors := map[string]bool{}
	retireBatch := false
	for _, e := range out {
		if e.Operation == string(vaultbinding.BindRetireTee) {
			retireBatch = true
		}
	}
	for i := range out {
		e := &out[i]
		inBatch := true
		if !utf8.ValidString(e.Handle) {
			return nil, fmt.Errorf("entry %d: handle must be valid text", i)
		}
		for _, r := range e.Handle {
			if unicode.IsSpace(r) || vaultBatchHiddenRune(r) {
				return nil, fmt.Errorf("entry %d: handle must not contain spaces, control, format or bidirectional characters", i)
			}
		}
		switch vaultbinding.BindingOp(e.Operation) {
		case vaultbinding.BindPromote, vaultbinding.BindUpdatePolicy, vaultbinding.BindRevokePending, vaultbinding.BindDeleteAfter:
		case vaultbinding.BindRetireTee:
			retires++
		case vaultbinding.BindUpdatePolicyFrom:
			// One approval each, except beside the retire_tee entries of the
			// build it retires; checkRetireBatch checks the rest. Its fields
			// are then checked as for one approval.
			if !retireBatch {
				return nil, fmt.Errorf("entry %d: update_policy_from is batched only beside retire_tee", i)
			}
			inBatch = false
		case vaultbinding.BindAppPolicy:
			apps++
			if e.Document != nil {
				if documents += len(*e.Document); documents > vaultBatchMaxDocumentBytes {
					return nil, fmt.Errorf("the documents of a batch are at most %d bytes together", vaultBatchMaxDocumentBytes)
				}
			}
		default:
			return nil, fmt.Errorf("entry %d: operation %q cannot be batched", i, e.Operation)
		}
		target, err := checkVaultOpFields(e.opFields(), inBatch)
		if err != nil {
			return nil, fmt.Errorf("entry %d: %v", i, err)
		}
		if e.Operation == string(vaultbinding.BindAppPolicy) {
			if len(ids) != 0 {
				return nil, errors.New("a batch of app policies relays no member_identities")
			}
		} else if err := checkVaultMemberIdentities(e.Members, ids); err != nil {
			return nil, fmt.Errorf("entry %d: %v", i, err)
		}
		if e.SuccessorHandle != "" && e.Operation != string(vaultbinding.BindDeleteAfter) {
			return nil, fmt.Errorf("entry %d: successor_handle is for delete_after only", i)
		}
		e.Target = target
		// What the wallet shows as the bound value.
		e.MeasurementDigest = target
		if e.Operation == string(vaultbinding.BindPromote) {
			t, err := vaultbinding.DeleteAfterTarget(e.Handle, target)
			if err != nil {
				return nil, fmt.Errorf("entry %d: %v", i, err)
			}
			successors[t] = true
		}
		key := e.Operation + " " + e.Handle
		if seen[key] {
			return nil, fmt.Errorf("entry %d: %s appears twice", i, key)
		}
		seen[key] = true
		e.Nonce, e.VaultOp, e.Binding = "", "", nil
		if err := checkContextAppID(e.Operation, e.Handle, e.Context.AppID); err != nil {
			return nil, fmt.Errorf("entry %d: %v", i, err)
		}
		// Never the subject of an entry (vault_approval_context.go).
		e.Context.AppName = ""
		e.Context.Summary = clipSummary(e.Context.Summary)
		e.Context.TargetProfile, e.Context.CurrentProfiles = profileContext(e.Operation, e.Context.TargetProfile, e.Context.CurrentProfiles)
		e.Context.CurrentDocument = currentDocumentContext(e.Operation, e.Context.CurrentDocument)
	}
	if apps != 0 && apps != len(out) {
		return nil, errors.New("a batch is about apps or about keys: app_policy entries cannot sit beside vault operations")
	}
	if retires != 0 {
		if err := checkRetireBatch(out); err != nil {
			return nil, err
		}
	}
	for i := range out {
		if out[i].Operation == string(vaultbinding.BindDeleteAfter) && out[i].SuccessorHandle == "" && !successors[out[i].Target] {
			return nil, fmt.Errorf("entry %d: delete_after needs successor_handle, or the promote of its successor in the same batch", i)
		}
	}
	sort.Slice(out, func(a, b int) bool {
		if out[a].Handle != out[b].Handle {
			return out[a].Handle < out[b].Handle
		}
		return out[a].Operation < out[b].Operation
	})
	return out, nil
}

// appKeyPrefix begins the handle of every key an app owns:
// apps.privasys.org/<app id>/<key>.
const appKeyPrefix = "apps.privasys.org/"

// handleApp is the app id of an app key's handle, or "" when the handle is
// not one.
func handleApp(handle string) string {
	rest, ok := strings.CutPrefix(handle, appKeyPrefix)
	if !ok {
		return ""
	}
	app, key, ok := strings.Cut(rest, "/")
	if !ok || app == "" || key == "" {
		return ""
	}
	return app
}

// checkRetireBatch checks a batch that retires TEE profiles: retire_tee and
// update_policy_from entries only, on keys of one app.
func checkRetireBatch(entries []vaultBatchEntry) error {
	app := ""
	for i, e := range entries {
		switch vaultbinding.BindingOp(e.Operation) {
		case vaultbinding.BindRetireTee, vaultbinding.BindUpdatePolicyFrom:
		default:
			return fmt.Errorf("entry %d: a batch that retires TEE profiles holds retire_tee and update_policy_from entries only", i)
		}
		a := handleApp(e.Handle)
		if a == "" {
			return fmt.Errorf("entry %d: a batch that retires TEE profiles names app keys only (%s<app id>/...)", i, appKeyPrefix)
		}
		if app == "" {
			app = a
		} else if a != app {
			return fmt.Errorf("entry %d: a batch that retires TEE profiles names the keys of one app", i)
		}
	}
	return nil
}

// bindVaultBatch gives every entry its nonce, expiry and binding, and
// returns the batch id. Every entry expires with the batch, except a
// delete_after, which lives for its own ttl from now.
func bindVaultBatch(sub, label string, now, exp int64, entries []vaultBatchEntry, newNonce func() (string, error)) (string, [32]byte, error) {
	for i := range entries {
		nonce, err := newNonce()
		if err != nil {
			return "", [32]byte{}, err
		}
		e := &entries[i]
		entryExp := exp
		if e.Operation == string(vaultbinding.BindDeleteAfter) {
			ttl := e.TTLSeconds
			if ttl <= 0 && e.SuccessorHandle == "" {
				// Beside a promote, the delete waits for the migration or
				// upgrade to succeed. A created successor exists already, so
				// that form expires with the batch unless it asks for more
				// (within the ordinary limit, checked at validation).
				ttl = vaultDeleteAfterDefaultTTL
			}
			if entryExp = now + ttl; entryExp < exp {
				// Never shorter than the tap it is approved in.
				entryExp = exp
			}
		}
		fields, _, vaultOp, err := bindVaultOp(sub, e.opFields(), e.Target, nonce, entryExp)
		if err != nil {
			return "", [32]byte{}, errors.New("entry " + e.Handle + ": " + err.Error())
		}
		e.Nonce, e.VaultOp, e.Binding = nonce, vaultOp, &fields
	}
	batch := computeVaultBatchBinding(label, exp, entries)
	return bindingID(batch), batch, nil
}
