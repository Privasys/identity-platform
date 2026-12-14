// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * A key owner's statement that a vault group member was destroyed with its
 * host (op member_destroyed), checked as privasys.id and the runtime check it.
 * The vector is privasys.id's (idp member_destroyed_test.go), computed from
 * the runtime's DestroyedBinding text.
 */

jest.mock('@/utils/storage', () => ({ getItemAsync: jest.fn(async () => null), setItemAsync: jest.fn(), deleteItemAsync: jest.fn() }));
jest.mock('expo-crypto', () => ({ getRandomBytesAsync: jest.fn(async (n: number) => new Uint8Array(n)) }));
// vault-request-check reaches the native module (the dev vault check): none here.
jest.mock('../../modules/native-ratls/src/index', () => ({ verifyQuote: jest.fn(), RaTlsError: class extends Error {} }));
jest.mock('../services/app-attest', () => ({ getAttestationServerToken: jest.fn(async () => '') }));

import { createHash } from 'crypto';

import { appBindingVaultOp } from '@/services/vault-binding';
import { checkAppApproval, checkMemberDestroyedV2, isAppApproval } from '@/services/vault-approval-v2';
import { needsVaultCheck } from '@/services/vault-request-check';
import { vaultApprovalCopy } from '@/services/vault-approval-copy';

const GROUP = '274d4c4f-353d-4b7e-8aea-1a11b7697e0a';
const HANDLE = `group:${GROUP}:member:unknown`;
const STATED = 1796700000;
const EXP = 1796700600;
const NONCE = 'AAAAAAAAAAAAAAAAAAAAAA';
const APPROVER = 'oidc:0:user-sub';

function statement(type = 'privasys-member-destroyed', statedAt = STATED): string {
    return (
        `{"v":1,"type":"${type}","group_id":"${GROUP}","group_name":"prod-v0.44.0","member_id":"unknown","member_name":"paris-54304",` +
        `"remaining":[{"name":"london-54304","endpoint":"10.0.0.1:54304"},{"name":"roubaix-54304","endpoint":"10.0.0.2:54304"}],` +
        `"endpoint":"141.94.219.130:54304","evidence":"par-1 reinstalled with empty disks on 2026-12-05; the vault store is gone","stated_at":${statedAt}}`
    );
}
const TARGET = '9c5b6f6991a0ff88dfad8adfca8674683fd11afc0b04f240050f3cdf751a454c';
const VAULT_OP = 'fMqEOmP_alFQ7VBPtr9HjJkDJz22_iwaji_tFRc8zso';
const NOW = STATED + 30;

async function sha256Hex(s: string): Promise<string> {
    return createHash('sha256').update(s, 'utf8').digest('hex');
}

function summary(doc: string, target: string, over: Record<string, unknown> = {}, binding: Record<string, unknown> = {}) {
    return {
        operation: 'member_destroyed',
        handle: HANDLE,
        measurement: target,
        policy_version: 1,
        document: doc,
        binding: {
            members: [],
            op: 'member_destroyed',
            handle: HANDLE,
            target,
            policy_version: 1,
            approver: APPROVER,
            holder_head: '-',
            nonce: NONCE,
            exp: EXP,
            ...binding,
        },
        ...over,
    };
}

/** The vault_op privasys.id would issue for this statement and binding. */
function opFor(target: string, binding: Record<string, unknown> = {}): string {
    return appBindingVaultOp({
        op: 'member_destroyed',
        handle: (binding.handle as string) ?? HANDLE,
        target,
        policyVersion: 1,
        approver: (binding.approver as string) ?? APPROVER,
        nonce: NONCE,
        exp: EXP,
    });
}

describe('member_destroyed', () => {
    it('meets privasys.id and the runtime on one vector', async () => {
        expect(await sha256Hex(statement())).toBe(TARGET);
        expect(opFor(TARGET)).toBe(VAULT_OP);
    });

    it('shows the statement from its signed bytes', () => {
        const c = checkMemberDestroyedV2(VAULT_OP, summary(statement(), TARGET), NOW);
        expect(c).toEqual({
            withdrawn: false,
            groupId: GROUP,
            groupName: 'prod-v0.44.0',
            memberId: null,
            memberName: 'paris-54304',
            endpoint: '141.94.219.130:54304',
            evidence: 'par-1 reinstalled with empty disks on 2026-12-05; the vault store is gone',
            remaining: [
                { name: 'london-54304', endpoint: '10.0.0.1:54304' },
                { name: 'roubaix-54304', endpoint: '10.0.0.2:54304' },
            ],
            statedAt: STATED,
        });
        expect(checkAppApproval(VAULT_OP, summary(statement(), TARGET), NOW)).toBe(true);
        expect(isAppApproval('member_destroyed')).toBe(true);
        expect(needsVaultCheck({ summary: { operation: 'member_destroyed' } } as never)).toBe(false);
        expect(vaultApprovalCopy({ operation: 'member_destroyed' }).title).toBe('vaultApprovals.approveMemberDestroyed');
    });

    it('reads the last member of a retired group, with none remaining', async () => {
        const doc = statement().replace(/"remaining":\[[^\]]*\],/, '"remaining":[],');
        const target = await sha256Hex(doc);
        const checked = checkMemberDestroyedV2(opFor(target), summary(doc, target), NOW);
        expect(checked).not.toBeNull();
        expect(checked?.remaining).toEqual([]);
    });

    it('reads a withdrawal as one', async () => {
        const doc = statement('privasys-member-destroyed-withdrawn');
        const target = await sha256Hex(doc);
        expect(checkMemberDestroyedV2(opFor(target), summary(doc, target), NOW)?.withdrawn).toBe(true);
    });

    it('refuses what does not hold', async () => {
        const bad: [string, string, Record<string, unknown>?, Record<string, unknown>?][] = [
            ['other type', statement('privasys-member-gone')],
            ['stated long ago', statement(undefined, NOW - 1500)],
            ['extra field', statement().replace('"v":1,', '"v":1,"x":1,')],
            ['field case', statement().replace('"member_name"', '"Member_Name"')],
            ['remaining is itself', statement().replace('10.0.0.1:54304', '141.94.219.130:54304')],
            ['remaining twice', statement().replace('10.0.0.2:54304', '10.0.0.1:54304')],
            ['remaining named twice', statement().replace('roubaix-54304', 'london-54304')],
            ['no port', statement().replace('141.94.219.130:54304', '141.94.219.130')],
            ['name with a newline', statement().replace('"paris-54304"', '"paris\\n54304"')],
            ['name with a direction mark', statement().replace('"paris-54304"', '"paris\\u202e54304"')],
            ['empty evidence', statement().replace(/"evidence":"[^"]*"/, '"evidence":""')],
            ['other group', statement().replace(`"group_id":"${GROUP}"`, '"group_id":"00000000-0000-0000-0000-000000000000"')],
            ['version 2', statement().replace('"v":1', '"v":2')],
        ];
        for (const [name, doc] of bad) {
            const target = await sha256Hex(doc);
            expect([name, checkMemberDestroyedV2(opFor(target), summary(doc, target), NOW)]).toEqual([name, null]);
        }
        // The binding must be the runtime's: one approver, policy version 1, no holder, no vaults.
        const doc = statement();
        const cases: [string, Record<string, unknown>, Record<string, unknown>][] = [
            ['other target', {}, { target: '0'.repeat(64) }],
            ['issuer 1', {}, { approver: 'oidc:1:user-sub' }],
            ['policy version 0', { policy_version: 0 }, { policy_version: 0 }],
            ['a holder', {}, { approver: 'a'.repeat(64), holder_head: 'b'.repeat(64) }],
            ['vaults named', {}, { members: ['c'.repeat(64)] }],
            ['no document', { document: undefined }, {}],
            ['expired', {}, { exp: NOW - 1 }],
        ];
        for (const [name, over, binding] of cases) {
            const s = summary(doc, TARGET, over, binding);
            expect([name, checkMemberDestroyedV2(opFor(TARGET, binding), s, NOW)]).toEqual([name, null]);
        }
        // A vault_op that is not this text.
        expect(checkMemberDestroyedV2(VAULT_OP.replace('f', 'g'), summary(doc, TARGET), NOW)).toBeNull();
    });
});
