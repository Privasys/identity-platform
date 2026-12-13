// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * An app's policy on the current text, with no vaults named (wire formats
 * §16), against Vaults' vectors (fixtures/app-approval-vectors.json, a copy of
 * enclave-os-vault/testdata/app_approval_vectors.json, Mini 8e14bd4).
 */

jest.mock('@/utils/storage', () => ({ getItemAsync: jest.fn(async () => null), setItemAsync: jest.fn(), deleteItemAsync: jest.fn() }));
jest.mock('expo-crypto', () => ({ getRandomBytesAsync: jest.fn(async (n: number) => new Uint8Array(n)) }));
// vault-request-check reaches the native module (the dev vault check): none here.
jest.mock('../../modules/native-ratls/src/index', () => ({ verifyQuote: jest.fn(), RaTlsError: class extends Error {} }));
jest.mock('../services/app-attest', () => ({ getAttestationServerToken: jest.fn(async () => '') }));

import { appBindingText, appBindingVaultOp, bindingText } from '@/services/vault-binding';
import { appRecoveryTarget, checkAppApproval, checkAppPolicyV2, checkAppRecoveryV2, isAppApproval } from '@/services/vault-approval-v2';
import { needsVaultCheck } from '@/services/vault-request-check';

// eslint-disable-next-line @typescript-eslint/no-require-imports
const v = require('./fixtures/app-approval-vectors.json');
const a = v.app_policy;
const handle = `app:${a.app_id}:policy`;
const NOW = a.exp - 60;

/** A request as privasys.id relays it for this approval. */
function request(over: Record<string, unknown> = {}, binding: Record<string, unknown> = {}) {
    return {
        vault_op: a.vault_op,
        summary: {
            operation: 'app_policy',
            handle,
            measurement: a.target,
            policy_version: a.seq,
            binding: {
                members: [],
                op: 'app_policy',
                handle,
                target: a.target,
                policy_version: a.seq,
                approver: a.approver,
                holder_head: '-',
                nonce: a.nonce,
                exp: a.exp,
                ...binding,
            },
            document: a.document,
            ...over,
        },
    } as any;
}

describe("an app's policy on the current text", () => {
    it('writes the same text and vault_op as the vectors', () => {
        const b = { op: 'app_policy' as const, handle, target: a.target, policyVersion: a.seq, approver: a.approver, nonce: a.nonce, exp: a.exp };
        expect(appBindingText(b)).toBe(a.text);
        expect(appBindingVaultOp(b)).toBe(a.vault_op);
        // A vault's text always names its vaults.
        expect(() => bindingText({ ...b, op: 'promote', members: [] })).toThrow(/members/);
    });

    it('passes the check with its document, as an approval the app checks itself', () => {
        expect(checkAppPolicyV2(a.vault_op, request({ document: a.document }).summary, NOW)).toEqual({
            appId: a.app_id,
            seq: a.seq,
            document: a.document,
        });
        expect(checkAppApproval(a.vault_op, request({ document: a.document }).summary, NOW)).toBe(true);
        // Without its document the holder would approve a digest they cannot read.
        expect(checkAppPolicyV2(a.vault_op, request({ document: undefined }).summary, NOW)).toBeNull();
        expect(checkAppApproval(a.vault_op, request({ document: undefined }).summary, NOW)).toBe(false);
        expect(isAppApproval('app_policy')).toBe(true);
        expect(needsVaultCheck(request())).toBe(false);
    });

    it('refuses what the vectors refuse, and anything else that disagrees', () => {
        const other = v.refused.find((r: any) => r.name === 'an approval for another document');
        const cases: [string, ReturnType<typeof request>][] = [
            ['vaults named', request({}, { members: ['11'.repeat(32)] })],
            ['another app', request({ handle: 'app:fedcba9876543210fedcba9876543210:policy' }, { handle: 'app:fedcba9876543210fedcba9876543210:policy' })],
            ['another document sent with it', request({ document: other.document })],
            ['a document of another app at the same digest claim', request({ document: a.document.replace(a.app_id, 'f'.repeat(32)) })],
            ['a handle that is not a policy', request({ handle: 'vaults/x/k' }, { handle: 'vaults/x/k' })],
            ['a holder approver', request({}, { approver: 'ab'.repeat(32), holder_head: 'cd'.repeat(32) })],
            ['another seq', request({ policy_version: 32 }, { policy_version: 32 })],
        ];
        for (const [name, r] of cases) {
            expect([name, checkAppPolicyV2(r.vault_op, r.summary, NOW)]).toEqual([name, null]);
        }
        // Expired, or further ahead than any approval lives.
        expect(checkAppPolicyV2(a.vault_op, request({ document: a.document }).summary, a.exp)).toBeNull();
        expect(checkAppPolicyV2(a.vault_op, request({ document: a.document }).summary, a.exp - 3600)).toBeNull();
        // A vault approval's vault_op is not this one's.
        const vault = v.refused.find((r: any) => r.where === 'runtime' && r.name.startsWith('a vault approval'));
        expect(checkAppPolicyV2(vault.vault_op, request({ document: a.document }).summary, NOW)).toBeNull();
    });
});

describe('a Drive tenant recovery on the current text', () => {
    const r = v.app_recovery;
    const rhandle = `app:${r.app_id}:recover:${r.recovery_id}`;
    const grant = { recovery_id: r.recovery_id, tenant_id: r.tenant_id, grantee_sub: r.grantee_sub, ttl_seconds: r.ttl_seconds, reason: r.reason };
    const now = r.exp - 60;
    function recovery(over: Record<string, unknown> = {}, binding: Record<string, unknown> = {}) {
        return {
            operation: 'app_recovery',
            handle: rhandle,
            measurement: r.target,
            binding: { members: [], op: 'app_recovery', handle: rhandle, target: r.target, policy_version: 0, approver: r.approver, holder_head: '-', nonce: r.nonce, exp: r.exp, ...binding },
            ...over,
        } as any;
    }

    it('binds what it grants, the reason included, and passes the check', () => {
        expect(appRecoveryTarget(grant)).toBe(r.target);
        expect(appBindingText({ op: 'app_recovery', handle: rhandle, target: r.target, policyVersion: 0, approver: r.approver, nonce: r.nonce, exp: r.exp })).toBe(r.text);
        expect(checkAppRecoveryV2(r.vault_op, recovery({ recovery: grant }), now)).toEqual({ appId: r.app_id, recoveryId: r.recovery_id, recovery: grant });
        expect(checkAppApproval(r.vault_op, recovery({ recovery: grant }), now)).toBe(true);
        // Without what it grants the holder would approve a digest they cannot read.
        expect(checkAppRecoveryV2(r.vault_op, recovery(), now)).toBeNull();
        expect(isAppApproval('app_recovery')).toBe(true);
    });

    it('refuses a longer grant, another reason, a version, or a recovery id that is not a UUID', () => {
        expect(r.refused[0].vault_op).not.toBe(r.vault_op);
        expect(checkAppRecoveryV2(r.refused[0].vault_op, recovery({ recovery: grant }), now)).toBeNull();
        expect(checkAppRecoveryV2(r.vault_op, recovery({ recovery: { ...grant, ttl_seconds: 86400 } }), now)).toBeNull();
        expect(checkAppRecoveryV2(r.vault_op, recovery({ recovery: { ...grant, reason: 'Something else' } }), now)).toBeNull();
        expect(checkAppRecoveryV2(r.vault_op, recovery({ recovery: grant }, { policy_version: 1 }), now)).toBeNull();
        const notUuid = `app:${r.app_id}:recover:r1`;
        expect(checkAppRecoveryV2(r.vault_op, recovery({ handle: notUuid, recovery: grant }, { handle: notUuid }), now)).toBeNull();
        expect(checkAppRecoveryV2(r.vault_op, recovery({ recovery: grant }, { members: ['11'.repeat(32)] }), now)).toBeNull();
    });
});
