// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Batches of vault approvals on binding v2 for tests: two vault identities that
 * agree with themselves, entries bound to them, and the answer privasys.id's
 * batch/pending gives for a list.
 */

import { createHash } from 'crypto';

import { computeVaultBatchId } from '@/services/vault-approval-batch';
import { bindingVaultOp } from '@/services/vault-binding';
import type { VaultIdentity } from '@/services/vault-identity';

export const BUILD = '47'.repeat(32);
export const EXP = 1_800_000_300;
export const LABEL = 'Upgrade x';
export const PROFILE = 'ab'.repeat(32);

export function identity(pubByte: number): VaultIdentity {
    const billing = 'b'.repeat(64);
    const pub = Buffer.concat([Buffer.from([0x04]), Buffer.alloc(64, pubByte)]);
    const id = createHash('sha256').update('privasys-vault-member-v1\n').update(pub).digest('hex');
    const quote = Buffer.alloc(48 + 384 + 16);
    quote.writeUInt16LE(3, 0);
    Buffer.from(BUILD, 'hex').copy(quote, 48 + 64);
    createHash('sha256').update(`privasys-vault-identity-v1\n${id}\n${billing}`).digest().copy(quote, 48 + 320);
    return { member_id: id, member_public_key: pub.toString('hex'), billing_id: billing, mrenclave: BUILD, quote_b64: quote.toString('base64url') };
}

export const A = identity(1);
export const B = identity(2);
export const MEMBERS = [A.member_id, B.member_id];

/** One entry, bound to the two vaults above. */
export function entry(op: string, handle: string, target: string, over: Record<string, unknown> = {}, exp = EXP, policyVersion = 3) {
    const nonce = 'AAAAAAAAAAAAAAAAAAAAAA';
    const binding = { members: MEMBERS, op, handle, target, policy_version: policyVersion, approver: 'oidc:0:user-1', holder_head: '-', nonce, exp };
    const vault_op = bindingVaultOp({ members: MEMBERS, op: op as any, handle, target, policyVersion, approver: binding.approver, nonce, exp });
    return { operation: op, handle, measurement_digest: target, policy_version: policyVersion, nonce, vault_op, binding, ...over } as Record<string, any>;
}

/** The batch/pending answer for a list, its id recomputed: what a server that
 *  wanted the list to pass would send. */
export function answer(entries: Record<string, any>[], over: Record<string, unknown> = {}, label = LABEL, exp = EXP) {
    const batch_id = computeVaultBatchId(label, exp, entries.map((e) => ({ operation: e.operation, vaultOp: e.vault_op })));
    return {
        batch_id,
        label,
        exp,
        entries,
        member_identities: [A, B],
        options: { publicKey: { challenge: batch_id, rpId: 'privasys.id', allowCredentials: [{ type: 'public-key', id: 'cred' }] } },
        ...over,
    } as Record<string, any>;
}

/** Promotes of three keys of one app, in canonical order. */
export function promotes(app = 'ab'.repeat(16)) {
    return ['registry-cred/default', 'session-encpub/k/v1', 'storage-kek/v1'].map((k) =>
        entry('promote', `apps.privasys.org/${app}/${k}`, PROFILE),
    );
}
