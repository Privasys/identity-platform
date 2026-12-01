// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * A batch of app policies on the current text (wire formats §16.6): each entry
 * its own text with no vaults and its own document, of any app. The card shows
 * every document; one entry that fails refuses the whole batch.
 */

jest.mock('@/utils/storage', () => ({ getItemAsync: jest.fn(async () => null), setItemAsync: jest.fn(), deleteItemAsync: jest.fn() }));
jest.mock('expo-crypto', () => ({ getRandomBytesAsync: jest.fn(async (n: number) => new Uint8Array(n)) }));

import { sha256 } from '@noble/hashes/sha2.js';

import { appBindingVaultOp } from '@/services/vault-binding';
import { computeVaultBatchId, verifyVaultBatch, VaultBatchRefused } from '@/services/vault-approval-batch';
import { bytesToHex } from '@/utils/encoding';

const NOW = 1_800_000_000;
const EXP = NOW + 300;
const LABEL = 'Roll of host x';

function entry(app: string, seq: number, nonce: string, document?: string) {
    const doc = document ?? JSON.stringify({ v: 1, app_id: app, seq, owners: ['someone'] });
    const target = bytesToHex(sha256(new TextEncoder().encode(doc)));
    const handle = `app:${app}:policy`;
    const binding = { members: [], op: 'app_policy', handle, target, policy_version: seq, approver: 'oidc:0:owner', holder_head: '-', nonce, exp: EXP };
    const vaultOp = appBindingVaultOp({ op: 'app_policy', handle, target, policyVersion: seq, approver: 'oidc:0:owner', nonce, exp: EXP });
    return { operation: 'app_policy', handle, measurement_digest: target, policy_version: seq, nonce, vault_op: vaultOp, binding, document: doc };
}

function answer(entries: Record<string, unknown>[]) {
    const batchId = computeVaultBatchId(LABEL, EXP, entries.map((e) => ({ operation: e.operation as string, vaultOp: e.vault_op as string })));
    return { batchId, body: { batch_id: batchId, label: LABEL, exp: EXP, entries, options: { publicKey: { challenge: batchId } } } };
}

const A = 'a'.repeat(32);
const B = 'b'.repeat(32);

it('takes app policies of several apps, each with its document', () => {
    const { batchId, body } = answer([entry(A, 7, 'AAAAAAAAAAAAAAAAAAAAAA'), entry(B, 3, 'BBBBBBBBBBBBBBBBBBBBBB')]);
    const v = verifyVaultBatch(batchId, body);
    expect(v.entries.map((e) => [e.operation, e.handle, e.policyVersion])).toEqual([
        ['app_policy', `app:${A}:policy`, 7],
        ['app_policy', `app:${B}:policy`, 3],
    ]);
    expect(v.entries.every((e) => typeof e.document === 'string')).toBe(true);
    // No vaults named, so no release to check.
    expect(v.builds).toBeUndefined();
});

it('refuses the whole batch when one entry fails its check', () => {
    const good = entry(A, 7, 'AAAAAAAAAAAAAAAAAAAAAA');
    const other = entry(B, 3, 'BBBBBBBBBBBBBBBBBBBBBB');
    const cases: Record<string, unknown>[][] = [
        // A document that is not the one its entry binds.
        [good, { ...other, document: JSON.stringify({ v: 1, app_id: B, seq: 4 }) }],
        // An entry without its document.
        [good, { ...other, document: undefined }],
        // An entry that names vaults.
        [good, { ...other, binding: { ...other.binding, members: ['11'.repeat(32)] } }],
    ];
    for (const entries of cases) {
        const { batchId, body } = answer(entries);
        expect(() => verifyVaultBatch(batchId, body)).toThrow(VaultBatchRefused);
    }
});

it('never mixes app policies with vault operations or with v1 entries', () => {
    const app = entry(A, 7, 'AAAAAAAAAAAAAAAAAAAAAA');
    const vault = { operation: 'promote', handle: 'vaults/x/k', measurement_digest: 'ab'.repeat(32), policy_version: 1, nonce: 'CCCCCCCCCCCCCCCCCCCCCC', vault_op: 'x', binding: { members: ['11'.repeat(32)] } };
    const v1 = { operation: 'app-policy', handle: `app:${B}:policy`, measurement_digest: 'ab'.repeat(32), policy_version: 1, nonce: 'DDDDDDDDDDDDDDDDDDDDDD', vault_op: 'y' };
    for (const entries of [[app, vault], [app, v1]]) {
        const { batchId, body } = answer(entries);
        expect(() => verifyVaultBatch(batchId, body)).toThrow(VaultBatchRefused);
    }
});
