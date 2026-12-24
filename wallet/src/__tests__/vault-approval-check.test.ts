// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

// The dev-build check reaches the native module (vault-dev-check): mocked here.
jest.mock('../../modules/native-ratls/src/index', () => ({ verifyQuote: jest.fn(), RaTlsError: class extends Error {} }));
jest.mock('../services/app-attest', () => ({ getAttestationServerToken: jest.fn(async () => '') }));
jest.mock('@/utils/storage', () => {
    const mockStore: Record<string, string> = {};
    return {
        mockStore,
        getItemAsync: jest.fn(async (k: string) => mockStore[k] ?? null),
        setItemAsync: jest.fn(async (k: string, v: string) => {
            mockStore[k] = v;
        }),
        deleteItemAsync: jest.fn(async (k: string) => {
            delete mockStore[k];
        }),
    };
});

import { createHash } from 'crypto';

import { checkAppApproval, checkVaultApproval, isAppApproval, releaseVerdict, type ApprovalCheckSummary } from '@/services/vault-approval-check';
import { bindingVaultOp } from '@/services/vault-binding';
import { policyDigest, type VaultIdentity } from '@/services/vault-identity';
import { forgetPublishedReleases } from '@/services/vault-reshare';

const NOW = 1_800_000_000;
const PUBLISHED = '4f9f9b50814e650ce35a431f0c87e7823acdce7988e89e9152e132c8369b1c20'; // vault-v0.62.1

function identity(pubByte: number, mrenclave = PUBLISHED): VaultIdentity {
    const billing = 'b'.repeat(64);
    const pub = Buffer.concat([Buffer.from([0x04]), Buffer.alloc(64, pubByte)]);
    const id = createHash('sha256').update('privasys-vault-member-v1\n').update(pub).digest('hex');
    const quote = Buffer.alloc(48 + 384 + 16);
    quote.writeUInt16LE(3, 0);
    Buffer.from(mrenclave, 'hex').copy(quote, 48 + 64);
    createHash('sha256').update(`privasys-vault-identity-v1\n${id}\n${billing}`).digest().copy(quote, 48 + 320);
    return { member_id: id, member_public_key: pub.toString('hex'), billing_id: billing, mrenclave, quote_b64: quote.toString('base64url') };
}

const a = identity(1);
const b = identity(2);

/** A consistent approval, and the challenge it would sign. */
function approval(over: Partial<ApprovalCheckSummary['binding'] & object> = {}, extra: Partial<ApprovalCheckSummary> = {}) {
    const binding = {
        members: [a.member_id, b.member_id],
        op: 'promote',
        handle: 'vaults/x/k',
        target: '09'.repeat(32),
        policy_version: 4,
        approver: 'oidc:0:user-1',
        holder_head: '-',
        nonce: 'AAAAAAAAAAAAAAAAAAAAAA',
        exp: NOW + 120,
        ...over,
    };
    const summary: ApprovalCheckSummary = {
        operation: binding.op,
        handle: binding.handle,
        measurement: binding.target === '-' ? '' : binding.target,
        policy_version: binding.policy_version,
        binding,
        member_identities: [a, b],
        ...extra,
    };
    const vaultOp = bindingVaultOp({
        members: binding.members,
        op: binding.op as any,
        handle: binding.handle,
        target: binding.target === '-' ? undefined : binding.target,
        policyVersion: binding.policy_version,
        approver: binding.approver,
        nonce: binding.nonce,
        exp: binding.exp,
    });
    return { vaultOp, summary };
}

describe('a vault approval', () => {
    it('is accepted when what it shows is what it signs', () => {
        const { vaultOp, summary } = approval();
        expect(checkVaultApproval(vaultOp, summary, NOW)).toEqual({
            op: 'promote',
            members: [a.member_id, b.member_id].sort(),
            builds: [PUBLISHED],
            billingIds: ['b'.repeat(64)],
            exp: NOW + 120,
            newPolicy: undefined,
        });
    });

    it('is refused when the challenge is for anything else', () => {
        const { vaultOp, summary } = approval();
        const other = (edit: (s: ApprovalCheckSummary) => void) => {
            const s: ApprovalCheckSummary = JSON.parse(JSON.stringify(summary));
            edit(s);
            return checkVaultApproval(vaultOp, s, NOW);
        };
        expect(other((s) => (s.binding!.handle = 'vaults/x/other'))).toBeNull();
        expect(other((s) => (s.binding!.target = '0a'.repeat(32)))).toBeNull();
        expect(other((s) => (s.binding!.members = [a.member_id]))).toBeNull();
        expect(other((s) => (s.binding!.policy_version = 5))).toBeNull();
        expect(other((s) => (s.binding!.op = 'delete'))).toBeNull();
        expect(other((s) => (s.binding!.exp = NOW + 121))).toBeNull();
        expect(checkVaultApproval('AAAA', summary, NOW)).toBeNull();
    });

    it('is refused when the card says something the binding does not', () => {
        const { vaultOp, summary } = approval();
        expect(checkVaultApproval(vaultOp, { ...summary, handle: 'vaults/x/shown' }, NOW)).toBeNull();
        expect(checkVaultApproval(vaultOp, { ...summary, operation: 'export' }, NOW)).toBeNull();
        expect(checkVaultApproval(vaultOp, { ...summary, measurement: '0a'.repeat(32) }, NOW)).toBeNull();
        expect(checkVaultApproval(vaultOp, { ...summary, policy_version: 9 }, NOW)).toBeNull();
    });

    it('is refused without an identity for every vault named, or once expired', () => {
        const { vaultOp, summary } = approval();
        expect(checkVaultApproval(vaultOp, { ...summary, member_identities: [a] }, NOW)).toBeNull();
        expect(checkVaultApproval(vaultOp, { ...summary, member_identities: undefined }, NOW)).toBeNull();
        expect(checkVaultApproval(vaultOp, summary, NOW + 120)).toBeNull();
    });

    it('is refused when it is neither an issuer approval nor a whole holder one', () => {
        const pinned = approval({ holder_head: 'ab'.repeat(32) });
        expect(checkVaultApproval(pinned.vaultOp, pinned.summary, NOW)).toBeNull();
        const holder = approval({ approver: 'cd'.repeat(32) });
        expect(checkVaultApproval(holder.vaultOp, holder.summary, NOW)).toBeNull();
    });

    it('passes a holder approval bound to its head, and names the holder', () => {
        const over = { approver: 'cd'.repeat(32), holder_head: 'ab'.repeat(32) };
        const { summary } = approval(over);
        const b = summary.binding!;
        const vaultOp = bindingVaultOp({
            members: b.members,
            op: b.op as any,
            handle: b.handle,
            target: b.target,
            policyVersion: b.policy_version,
            approver: b.approver,
            holderHead: b.holder_head,
            nonce: b.nonce,
            exp: b.exp,
        });
        expect(checkVaultApproval(vaultOp, summary, NOW)?.holder).toEqual({ holderId: 'cd'.repeat(32), holderHead: 'ab'.repeat(32) });
        // The head is bound: the same fields without it are another operation.
        expect(checkVaultApproval(approval(over).vaultOp, summary, NOW)).toBeNull();
        // An issuer approval names no holder.
        const issuer = approval();
        expect(checkVaultApproval(issuer.vaultOp, issuer.summary, NOW)?.holder).toBeUndefined();
    });

    it('refuses a policy update that leaves out the rules it replaces, and a policy on another operation', () => {
        const policy = { operations: [{ ops: ['Sign'] }], version: 2 };
        const plain = approval({ op: 'update_policy', target: policyDigest(policy) }, { new_policy: policy });
        expect(checkVaultApproval(plain.vaultOp, plain.summary, NOW)).toBeNull();
        const promote = approval({}, { new_policy: policy });
        expect(checkVaultApproval(promote.vaultOp, promote.summary, NOW)).toBeNull();
    });

    it('accepts an operation that binds nothing more', () => {
        const del = approval({ op: 'delete', target: '-' });
        expect(checkVaultApproval(del.vaultOp, del.summary, NOW)?.op).toBe('delete');
    });
});

describe('the vaults\' release', () => {
    beforeEach(() => {
        forgetPublishedReleases();
        (global as any).fetch = jest.fn(async () => ({ ok: false, status: 403 }));
    });

    it('is named when every vault runs one published release', async () => {
        const { vaultOp, summary } = approval();
        const checked = checkVaultApproval(vaultOp, summary, NOW)!;
        const got = await releaseVerdict(checked.builds);
        expect(got).toEqual({ kind: 'ok', release: expect.objectContaining({ version: 'v0.62.1' }) });
    });

    it('is not, when the vaults differ or GitHub cannot say', async () => {
        expect((await releaseVerdict([PUBLISHED, 'ee'.repeat(32)])).kind).toBe('unpublished');
        expect((await releaseVerdict(['ee'.repeat(32)])).kind).toBe('unreachable');
    });
});

describe('a request without a binding', () => {

    it('is refused for every vault operation', () => {
        for (const operation of ['promote', 'export', 'reshare', 'update_policy', 'delete', 'create', 'policy-update']) {
            const { vaultOp, summary } = approval({ op: operation === 'policy-update' ? 'update_policy' : operation });
            expect(checkVaultApproval(vaultOp, { ...summary, operation, binding: undefined }, NOW)).toBeNull();
        }
    });

    it('is an app policy or an app recovery on the current text only', () => {
        expect(isAppApproval('app_policy')).toBe(true);
        expect(isAppApproval('app_recovery')).toBe(true);
        for (const operation of ['app-policy', 'app-recovery', 'promote', 'toString']) {
            expect(isAppApproval(operation)).toBe(false);
            // The first binding text is refused, whatever it would recompute to.
            expect(checkAppApproval('x', { operation, handle: 'app:0123:policy', measurement: '09'.repeat(32), policy_version: 4 })).toBe(false);
        }
    });

    it('lets the delete of an old key wait for the key that replaces it', () => {
        const { deleteAfterTarget } = require('@/services/vault-binding');
        const target = deleteAfterTarget('apps/x/data-v8', '');
        const good = approval({ op: 'delete_after', handle: 'apps/x/data-v7', target, exp: NOW + 300 }, { successor_handle: 'apps/x/data-v8' });
        expect(checkVaultApproval(good.vaultOp, good.summary, NOW)?.successor).toBe('apps/x/data-v8');
        // Its successor exists already: held for an hour, it is refused.
        const held = approval({ op: 'delete_after', handle: 'apps/x/data-v7', target, exp: NOW + 3600 }, { successor_handle: 'apps/x/data-v8' });
        expect(checkVaultApproval(held.vaultOp, held.summary, NOW)).toBeNull();
        // Another successor than the one bound, none, itself, or one on another operation.
        expect(checkVaultApproval(good.vaultOp, { ...good.summary, successor_handle: 'apps/x/data-v9' }, NOW)).toBeNull();
        expect(checkVaultApproval(good.vaultOp, { ...good.summary, successor_handle: undefined }, NOW)).toBeNull();
        const self = approval({ op: 'delete_after', handle: 'apps/x/k', target: deleteAfterTarget('apps/x/k', '') }, { successor_handle: 'apps/x/k' });
        expect(checkVaultApproval(self.vaultOp, self.summary, NOW)).toBeNull();
        const promote = approval({}, { successor_handle: 'apps/x/data-v8' });
        expect(checkVaultApproval(promote.vaultOp, promote.summary, NOW)).toBeNull();
    });
});

describe('rules bound with the rules they replace, and a key created under approval', () => {
    const { updatePolicyFromTarget } = require('@/services/vault-binding');
    const vector = require('../../../idp/internal/vaultbinding/testdata/binding_vectors.json');

    it('computes the vault\'s target for update_policy_from', () => {
        const v = vector.binding_v2_update_policy_from;
        expect(policyDigest(JSON.parse(v.current_policy_as_get_policy_returns_it))).toBe(v.current_pd);
        expect(updatePolicyFromTarget(v.current_pd, v.new_pd)).toBe(v.target);
    });

    it('accepts a change bound to both sets of rules, and gives both to the card', () => {
        const current = { operations: [], version: 1 };
        const next = { operations: [], version: 2 };
        const target = updatePolicyFromTarget(policyDigest(current), policyDigest(next));
        const good = approval({ op: 'update_policy_from', target }, { new_policy: next, current_policy: current });
        const got = checkVaultApproval(good.vaultOp, good.summary, NOW);
        expect(got?.currentPolicy).toEqual(current);
        expect(got?.newPolicy).toEqual(next);
        // Other rules in force than the ones bound, none, or the plain form with a current policy.
        expect(checkVaultApproval(good.vaultOp, { ...good.summary, current_policy: { operations: [], version: 9 } }, NOW)).toBeNull();
        expect(checkVaultApproval(good.vaultOp, { ...good.summary, current_policy: undefined }, NOW)).toBeNull();
        const plain = approval({ op: 'update_policy', target: policyDigest(next) }, { new_policy: next, current_policy: current });
        expect(checkVaultApproval(plain.vaultOp, plain.summary, NOW)).toBeNull();
    });

    it('accepts a creation bound to the rules the key is born with, at version 0', () => {
        const rules = { operations: [], version: 1 };
        const good = approval({ op: 'create', target: policyDigest(rules), policy_version: 0 }, { new_policy: rules });
        expect(checkVaultApproval(good.vaultOp, good.summary, NOW)?.op).toBe('create');
        const versioned = approval({ op: 'create', target: policyDigest(rules), policy_version: 1 }, { new_policy: rules });
        expect(checkVaultApproval(versioned.vaultOp, versioned.summary, NOW)).toBeNull();
        expect(checkVaultApproval(good.vaultOp, { ...good.summary, new_policy: { operations: [], version: 2 } }, NOW)).toBeNull();
    });
});
