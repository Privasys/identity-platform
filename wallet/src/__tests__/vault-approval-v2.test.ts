// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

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

import { bindsReplacedRules, checkAppApproval, checkV2, isAppApproval, refusedOnRelease, releaseVerdict, type V2Summary } from '@/services/vault-approval-v2';
import { bindingVaultOp } from '@/services/vault-binding';
import { policyDigest, type VaultIdentity } from '@/services/vault-identity';
import { forgetPublishedReleases } from '@/services/vault-reshare';

const NOW = 1_800_000_000;
const PUBLISHED = '6b516eab16067c519627e6fe26b636da861ccf5722f20ea37ef6559b8925b435'; // vault-v0.39.0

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

/** A consistent v2 approval, and the challenge it would sign. */
function approval(over: Partial<V2Summary['binding'] & object> = {}, extra: Partial<V2Summary> = {}) {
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
    const summary: V2Summary = {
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

describe('a v2 vault approval', () => {
    it('is accepted when what it shows is what it signs', () => {
        const { vaultOp, summary } = approval();
        expect(checkV2(vaultOp, summary, NOW)).toEqual({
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
        const other = (edit: (s: V2Summary) => void) => {
            const s: V2Summary = JSON.parse(JSON.stringify(summary));
            edit(s);
            return checkV2(vaultOp, s, NOW);
        };
        expect(other((s) => (s.binding!.handle = 'vaults/x/other'))).toBeNull();
        expect(other((s) => (s.binding!.target = '0a'.repeat(32)))).toBeNull();
        expect(other((s) => (s.binding!.members = [a.member_id]))).toBeNull();
        expect(other((s) => (s.binding!.policy_version = 5))).toBeNull();
        expect(other((s) => (s.binding!.op = 'delete'))).toBeNull();
        expect(other((s) => (s.binding!.exp = NOW + 121))).toBeNull();
        expect(checkV2('AAAA', summary, NOW)).toBeNull();
    });

    it('is refused when the card says something the binding does not', () => {
        const { vaultOp, summary } = approval();
        expect(checkV2(vaultOp, { ...summary, handle: 'vaults/x/shown' }, NOW)).toBeNull();
        expect(checkV2(vaultOp, { ...summary, operation: 'export' }, NOW)).toBeNull();
        expect(checkV2(vaultOp, { ...summary, measurement: '0a'.repeat(32) }, NOW)).toBeNull();
        expect(checkV2(vaultOp, { ...summary, policy_version: 9 }, NOW)).toBeNull();
    });

    it('is refused without an identity for every vault named, or once expired', () => {
        const { vaultOp, summary } = approval();
        expect(checkV2(vaultOp, { ...summary, member_identities: [a] }, NOW)).toBeNull();
        expect(checkV2(vaultOp, { ...summary, member_identities: undefined }, NOW)).toBeNull();
        expect(checkV2(vaultOp, summary, NOW + 120)).toBeNull();
    });

    it('is refused when it is neither an issuer approval nor a whole holder one', () => {
        const pinned = approval({ holder_head: 'ab'.repeat(32) });
        expect(checkV2(pinned.vaultOp, pinned.summary, NOW)).toBeNull();
        const holder = approval({ approver: 'cd'.repeat(32) });
        expect(checkV2(holder.vaultOp, holder.summary, NOW)).toBeNull();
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
        expect(checkV2(vaultOp, summary, NOW)?.holder).toEqual({ holderId: 'cd'.repeat(32), holderHead: 'ab'.repeat(32) });
        // The head is bound: the same fields without it are another operation.
        expect(checkV2(approval(over).vaultOp, summary, NOW)).toBeNull();
        // An issuer approval names no holder.
        const issuer = approval();
        expect(checkV2(issuer.vaultOp, issuer.summary, NOW)?.holder).toBeUndefined();
    });

    it('binds a policy update to the policy it shows', () => {
        const policy = { operations: [{ ops: ['Sign'] }], version: 2 };
        const good = approval({ op: 'update_policy', target: policyDigest(policy) }, { new_policy: policy });
        expect(checkV2(good.vaultOp, good.summary, NOW)?.newPolicy).toEqual(policy);
        // Another policy than the one bound, none at all, or one on another operation.
        expect(checkV2(good.vaultOp, { ...good.summary, new_policy: { ...policy, version: 3 } }, NOW)).toBeNull();
        expect(checkV2(good.vaultOp, { ...good.summary, new_policy: undefined }, NOW)).toBeNull();
        const promote = approval({}, { new_policy: policy });
        expect(checkV2(promote.vaultOp, promote.summary, NOW)).toBeNull();
    });

    it('accepts an operation that binds nothing more', () => {
        const del = approval({ op: 'delete', target: '-' });
        expect(checkV2(del.vaultOp, del.summary, NOW)?.op).toBe('delete');
    });
});

describe('the vaults\' release', () => {
    beforeEach(() => {
        forgetPublishedReleases();
        (global as any).fetch = jest.fn(async () => ({ ok: false, status: 403 }));
    });

    it('is named when every vault runs one published release', async () => {
        const { vaultOp, summary } = approval();
        const checked = checkV2(vaultOp, summary, NOW)!;
        const got = await releaseVerdict(checked.builds, [checked.op]);
        expect(got).toEqual({ kind: 'ok', release: expect.objectContaining({ version: 'v0.39.0' }) });
    });

    it('refuses a rule change without the rules it replaces, where the vaults can bind them', async () => {
        const build = '28b01b4b2de825bf19ed6a8622af95ecf61d3f759bf5ed0d8e6c8415acc6fa4b'; // vault-v0.42.0
        const on = (op: 'update_policy' | 'update_policy_from' | 'promote', b: string) =>
            releaseVerdict([b], [op]);
        expect((await on('update_policy', build)).kind).toBe('mismatch');
        expect((await on('update_policy_from', build)).kind).toBe('ok');
        expect((await on('promote', build)).kind).toBe('ok');
        // A release from before the vaults could bind them keeps the plain form.
        expect((await on('update_policy', PUBLISHED)).kind).toBe('ok');
    });

    it('knows which releases bind the rules being replaced', () => {
        expect(['v0.39.0', 'v0.41.0', 'v0.41.9', 'main', ''].map(bindsReplacedRules)).toEqual([false, false, false, false, false]);
        expect(['v0.42.0', 'v0.42.1', 'v0.100.0', 'v1.0.0'].map(bindsReplacedRules)).toEqual([true, true, true, true]);
    });

    it('is the same rule for a single approval and for each entry of a batch', () => {
        expect(refusedOnRelease('update_policy', 'v0.42.0')).toBe(true);
        expect(refusedOnRelease('update_policy', 'v0.41.0')).toBe(false);
        expect(refusedOnRelease('update_policy_from', 'v0.42.0')).toBe(false);
        expect(refusedOnRelease('promote', 'v0.44.0')).toBe(false);
    });

    it('is not, when the vaults differ or GitHub cannot say', async () => {
        expect((await releaseVerdict([PUBLISHED, 'ee'.repeat(32)], ['promote'])).kind).toBe('unpublished');
        expect((await releaseVerdict(['ee'.repeat(32)], ['promote'])).kind).toBe('unreachable');
    });
});

describe('a request without a binding', () => {
    const { computeVaultOp } = require('@/services/vault-approval-batch');

    it('is refused for every vault operation', () => {
        for (const operation of ['promote', 'export', 'reshare', 'update_policy', 'delete', 'create', 'policy-update']) {
            const { vaultOp, summary } = approval({ op: operation === 'policy-update' ? 'update_policy' : operation });
            expect(checkV2(vaultOp, { ...summary, operation, binding: undefined }, NOW)).toBeNull();
        }
    });

    it('is an app policy or an app recovery only, recomputed from what the card shows', () => {
        const s = { operation: 'app-policy', handle: 'app:0123:policy', measurement: '09'.repeat(32), policy_version: 4, nonce: 'n1', exp: NOW + 60 };
        const vaultOp = computeVaultOp(s.handle, s.measurement, 4, 'n1', NOW + 60);
        expect(isAppApproval('app-policy')).toBe(true);
        expect(isAppApproval('app-recovery')).toBe(true);
        expect(isAppApproval('promote')).toBe(false);
        expect(isAppApproval('toString')).toBe(false);
        expect(checkAppApproval(vaultOp, s)).toBe(true);
        expect(checkAppApproval(vaultOp, { ...s, measurement: '0a'.repeat(32) })).toBe(false);
        expect(checkAppApproval(vaultOp, { ...s, policy_version: 5 })).toBe(false);
        // The same binding for a vault key, or another operation, is not an app's.
        const key = { ...s, handle: 'vaults/x/k' };
        expect(checkAppApproval(computeVaultOp(key.handle, key.measurement, 4, 'n1', NOW + 60), key)).toBe(false);
        expect(checkAppApproval(vaultOp, { ...s, operation: 'promote' })).toBe(false);
        expect(checkAppApproval(vaultOp, { ...s, operation: 'toString' })).toBe(false);
        // One that does not say what it binds is refused, not shown unchecked.
        expect(checkAppApproval(vaultOp, { operation: s.operation, handle: s.handle, measurement: s.measurement })).toBe(false);
        expect(checkAppApproval(vaultOp, { ...s, nonce: undefined })).toBe(false);
        // An expired one is refused, as privasys.id would refuse it.
        expect(checkAppApproval(vaultOp, s, NOW + 60)).toBe(false);
        expect(checkAppApproval(vaultOp, s, NOW)).toBe(true);
    });

    it('is a recovery for the handle of a recovery, as a Drive binds it', () => {
        const r = { operation: 'app-recovery', handle: 'app:0123:recover:r1', measurement: '0b'.repeat(32), policy_version: 0, nonce: 'n2', exp: NOW + 60 };
        const vaultOp = computeVaultOp(r.handle, r.measurement, 0, 'n2', NOW + 60);
        expect(checkAppApproval(vaultOp, r)).toBe(true);
        // A recovery's binding never stands for a policy, nor a policy's for a recovery.
        expect(checkAppApproval(vaultOp, { ...r, operation: 'app-policy' })).toBe(false);
        const asPolicy = { ...r, handle: 'app:0123:policy' };
        expect(checkAppApproval(computeVaultOp(asPolicy.handle, r.measurement, 0, 'n2', NOW + 60), asPolicy)).toBe(false);
        for (const handle of ['app:0123:recover:', 'app::recover:r1', 'vaults/x/recover:r1', 'app:0123:recover:r 1']) {
            expect(checkAppApproval(computeVaultOp(handle, r.measurement, 0, 'n2', NOW + 60), { ...r, handle })).toBe(false);
        }
    });

    it('lets the delete of an old key wait for the key that replaces it', () => {
        const { deleteAfterTarget } = require('@/services/vault-binding');
        const target = deleteAfterTarget('apps/x/data-v8', '');
        const good = approval({ op: 'delete_after', handle: 'apps/x/data-v7', target, exp: NOW + 300 }, { successor_handle: 'apps/x/data-v8' });
        expect(checkV2(good.vaultOp, good.summary, NOW)?.successor).toBe('apps/x/data-v8');
        // Its successor exists already: held for an hour, it is refused.
        const held = approval({ op: 'delete_after', handle: 'apps/x/data-v7', target, exp: NOW + 3600 }, { successor_handle: 'apps/x/data-v8' });
        expect(checkV2(held.vaultOp, held.summary, NOW)).toBeNull();
        // Another successor than the one bound, none, itself, or one on another operation.
        expect(checkV2(good.vaultOp, { ...good.summary, successor_handle: 'apps/x/data-v9' }, NOW)).toBeNull();
        expect(checkV2(good.vaultOp, { ...good.summary, successor_handle: undefined }, NOW)).toBeNull();
        const self = approval({ op: 'delete_after', handle: 'apps/x/k', target: deleteAfterTarget('apps/x/k', '') }, { successor_handle: 'apps/x/k' });
        expect(checkV2(self.vaultOp, self.summary, NOW)).toBeNull();
        const promote = approval({}, { successor_handle: 'apps/x/data-v8' });
        expect(checkV2(promote.vaultOp, promote.summary, NOW)).toBeNull();
    });
});

describe('rules bound with the rules they replace, and a key created under approval', () => {
    const { updatePolicyFromTarget } = require('@/services/vault-binding');
    const vector = require('../../../idp/internal/vaultbinding/testdata/v2_vectors.json');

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
        const got = checkV2(good.vaultOp, good.summary, NOW);
        expect(got?.currentPolicy).toEqual(current);
        expect(got?.newPolicy).toEqual(next);
        // Other rules in force than the ones bound, none, or the plain form with a current policy.
        expect(checkV2(good.vaultOp, { ...good.summary, current_policy: { operations: [], version: 9 } }, NOW)).toBeNull();
        expect(checkV2(good.vaultOp, { ...good.summary, current_policy: undefined }, NOW)).toBeNull();
        const plain = approval({ op: 'update_policy', target: policyDigest(next) }, { new_policy: next, current_policy: current });
        expect(checkV2(plain.vaultOp, plain.summary, NOW)).toBeNull();
    });

    it('accepts a creation bound to the rules the key is born with, at version 0', () => {
        const rules = { operations: [], version: 1 };
        const good = approval({ op: 'create', target: policyDigest(rules), policy_version: 0 }, { new_policy: rules });
        expect(checkV2(good.vaultOp, good.summary, NOW)?.op).toBe('create');
        const versioned = approval({ op: 'create', target: policyDigest(rules), policy_version: 1 }, { new_policy: rules });
        expect(checkV2(versioned.vaultOp, versioned.summary, NOW)).toBeNull();
        expect(checkV2(good.vaultOp, { ...good.summary, new_policy: { operations: [], version: 2 } }, NOW)).toBeNull();
    });
});
