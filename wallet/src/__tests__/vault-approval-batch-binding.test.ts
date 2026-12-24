// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

import { createHash } from 'crypto';

import { computeVaultBatchId, describeVaultHandle, groupVaultBatch, teesRemovedOnly, verifyVaultBatch, VaultBatchRefused } from '@/services/vault-approval-batch';
import { bindingVaultOp, deleteAfterTarget, updatePolicyFromTarget } from '@/services/vault-binding';
import { policyDigest, type VaultIdentity } from '@/services/vault-identity';

const BUILD = '47'.repeat(32);
const EXP = 1_800_000_300;

function identity(pubByte: number): VaultIdentity {
    const billing = 'b'.repeat(64);
    const pub = Buffer.concat([Buffer.from([0x04]), Buffer.alloc(64, pubByte)]);
    const id = createHash('sha256').update('privasys-vault-member-v1\n').update(pub).digest('hex');
    const quote = Buffer.alloc(48 + 384 + 16);
    quote.writeUInt16LE(3, 0);
    Buffer.from(BUILD, 'hex').copy(quote, 48 + 64);
    createHash('sha256').update(`privasys-vault-identity-v1\n${id}\n${billing}`).digest().copy(quote, 48 + 320);
    return { member_id: id, member_public_key: pub.toString('hex'), billing_id: billing, mrenclave: BUILD, quote_b64: quote.toString('base64url') };
}

const a = identity(1);
const b = identity(2);
const members = [a.member_id, b.member_id];

function entry(op: string, handle: string, target: string, over: Record<string, unknown> = {}, exp = EXP) {
    const nonce = 'AAAAAAAAAAAAAAAAAAAAAA';
    const binding = { members, op, handle, target, policy_version: 3, approver: 'oidc:0:user-1', holder_head: '-', nonce, exp };
    const vault_op = bindingVaultOp({ members, op: op as any, handle, target, policyVersion: 3, approver: binding.approver, nonce, exp });
    return { operation: op, handle, measurement_digest: target, policy_version: 3, nonce, vault_op, binding, ...over };
}

function answer(entries: any[], over: Record<string, unknown> = {}) {
    const batch_id = computeVaultBatchId('Upgrade x', EXP, entries.map((e) => ({ operation: e.operation, vaultOp: e.vault_op })));
    return {
        batch_id,
        label: 'Upgrade x',
        exp: EXP,
        entries,
        member_identities: [a, b],
        options: { publicKey: { challenge: batch_id } },
        ...over,
    };
}

const PROFILE = 'ab'.repeat(32);

describe('delete_after target', () => {
    it('is what privasys.id computes', () => {
        // idp/internal/vaultbinding DeleteAfterTarget, same inputs.
        expect(deleteAfterTarget('apps/x/data-v2', PROFILE)).toBe('4468ea467a88466d002514e22d4af1d114794a8d97ed24694d7e4e39d2057cd5');
        expect(deleteAfterTarget('apps/x/data-v2', '')).toBe('987995df9ada8009cf264cedcede390f35dacee52c74049855eaa2a2a8447727');
    });
});

describe('a batch of approval binding entries', () => {
    const promote = entry('promote', 'apps/x/data-v2', PROFILE);
    const del = entry('delete_after', 'apps/x/data-v1', deleteAfterTarget('apps/x/data-v2', PROFILE), {}, EXP + 3300);

    it('is verified: a promote with the old key deleted after it', () => {
        const ans = answer([del, promote]);
        const got = verifyVaultBatch(ans.batch_id, ans);
        expect(got.entries.map((e) => e.operation)).toEqual(['delete_after', 'promote']);
        expect(got.builds).toEqual([BUILD]);
        expect(got.entries[0].bound?.exp).toBe(EXP + 3300);
        expect(got.entries[1].bound?.exp).toBe(EXP);
    });

    it('refuses a policy update: each is one approval, bound to the rules it replaces', () => {
        const policy = { operations: [], version: 2 };
        const upd = entry('update_policy_from', 'apps/y/k', policyDigest(policy), { new_policy: policy, current_policy: policy });
        const ans = answer([upd]);
        expect(() => verifyVaultBatch(ans.batch_id, ans)).toThrow(VaultBatchRefused);
    });

    const refused = (entries: any[], over: Record<string, unknown> = {}) => {
        const ans = answer(entries, over);
        return () => verifyVaultBatch(ans.batch_id, ans);
    };

    it('refuses an old key\'s delete without its successor\'s promote', () => {
        expect(refused([del])).toThrow(VaultBatchRefused);
        const elsewhere = entry('delete_after', 'apps/x/data-v1', 'cd'.repeat(32), {}, EXP + 60);
        expect(refused([elsewhere, promote])).toThrow(VaultBatchRefused);
    });

    it('accepts an old key\'s delete that names a created successor, alone', () => {
        const target = deleteAfterTarget('apps/x/data-v8', '');
        const alone = entry('delete_after', 'apps/x/data-v7', target, { successor_handle: 'apps/x/data-v8' }, EXP);
        const ans = answer([alone]);
        expect(verifyVaultBatch(ans.batch_id, ans).entries[0].bound?.successor).toBe('apps/x/data-v8');
        // Its successor exists already: held for most of an hour, it is refused.
        const held = entry('delete_after', 'apps/x/data-v7', target, { successor_handle: 'apps/x/data-v8' }, EXP + 3300);
        expect(refused([held])).toThrow(VaultBatchRefused);
        expect(refused([{ ...alone, successor_handle: 'apps/x/data-v9' }])).toThrow(VaultBatchRefused);
        expect(refused([{ ...alone, successor_handle: 'apps/x/data-v7' }])).toThrow(VaultBatchRefused);
        expect(refused([{ ...promote, successor_handle: 'apps/x/data-v8' }])).toThrow(VaultBatchRefused);
    });

    it('refuses an entry that outlives the batch, unless it is the old key\'s delete, within a day', () => {
        expect(refused([entry('promote', 'apps/x/data-v2', PROFILE, {}, EXP + 60)])).toThrow(VaultBatchRefused);
        const tooLong = entry('delete_after', 'apps/x/data-v1', deleteAfterTarget('apps/x/data-v2', PROFILE), {}, EXP + 86401);
        expect(refused([tooLong, promote])).toThrow(VaultBatchRefused);
    });

    it('refuses what does not hash, what it cannot place, and a mix of bindings', () => {
        expect(refused([{ ...promote, handle: 'apps/x/other' }])).toThrow(VaultBatchRefused);
        expect(refused([{ ...promote, measurement_digest: 'cd'.repeat(32) }])).toThrow(VaultBatchRefused);
        expect(refused([promote], { member_identities: [a] })).toThrow(VaultBatchRefused);
        expect(refused([promote], { member_identities: undefined })).toThrow(VaultBatchRefused);
        expect(refused([entry('export', 'apps/x/k', PROFILE)])).toThrow(VaultBatchRefused);
        expect(refused([entry('delete', 'apps/x/k', PROFILE)])).toThrow(VaultBatchRefused);
        const { binding: _drop, ...v1 } = entry('promote', 'apps/a/k', PROFILE);
        expect(refused([v1, promote])).toThrow(VaultBatchRefused);
        expect(refused([{ ...promote, binding: { ...promote.binding, holder_head: 'ab'.repeat(32) } }])).toThrow(VaultBatchRefused);
    });
});

describe("The attribute verifier's release", () => {
    const av = '304e0fe62f80473aa8c768916de8db65';
    const keys = [
        `apps.privasys.org/${av}/data/owner/mek/1`,
        `apps.privasys.org/${av}/f5/derive`,
    ].sort();

    it('is promoted onto its data key and its TEE-created key on one card, both under the verifier', () => {
        const ans = answer(keys.map((k) => entry('promote', k, PROFILE)));
        const got = verifyVaultBatch(ans.batch_id, ans);
        const groups = groupVaultBatch(got.entries);
        expect(groups).toHaveLength(1);
        expect(groups[0]).toMatchObject({ subject: 'app', id: av });
        expect(got.entries.map((e) => describeVaultHandle(e.handle).kind)).toEqual(['data', 'derive']);
    });

    it('takes the previous release away with retire_tee entries on one card', () => {
        const ans = answer(keys.map((k) => entry('retire_tee', k, PROFILE)));
        const got = verifyVaultBatch(ans.batch_id, ans);
        expect(got.entries.every((e) => e.operation === 'retire_tee')).toBe(true);
        expect(got.entries[0].measurementDigest).toBe(PROFILE);
    });
});

describe('A batch that retires access', () => {
    const av = '304e0fe62f80473aa8c768916de8db65';
    const other = 'ab'.repeat(16);
    const tee = (n: number) => ({ Tee: { name: `build-${n}`, measurements: [String(n).repeat(64).slice(0, 64)], required_oids: [] } });
    const current = { version: 1, principals: { owner: 'Owner', tees: [tee(1), tee(2), tee(3)] }, operations: [] };
    const narrowed = { version: 1, principals: { owner: 'Owner', tees: [tee(2), tee(3)] }, operations: [] };
    const rules = (handle: string, cur: unknown, next: unknown) =>
        entry('update_policy_from', handle, updatePolicyFromTarget(policyDigest(cur), policyDigest(next)), { new_policy: next, current_policy: cur });
    const retireCard = (narrow = rules(`apps.privasys.org/${av}/data/owner/mek/1`, current, narrowed)) =>
        [narrow, entry('retire_tee', `apps.privasys.org/${av}/f5/derive`, PROFILE)].sort(
            (x, y) => (x.handle < y.handle ? -1 : x.handle > y.handle ? 1 : 0),
        );

    it("accepts the attribute verifier's retire card: one rules narrowing and its key's retire_tee", () => {
        const ans = answer(retireCard());
        const got = verifyVaultBatch(ans.batch_id, ans);
        expect(got.entries.map((e) => e.operation).sort()).toEqual(['retire_tee', 'update_policy_from']);
        expect(got.entries.find((e) => e.operation === 'update_policy_from')?.narrowing).toEqual({
            removed: 1,
            removedBuilds: [{ label: expect.stringMatching(/^build-1 /), others: [] }],
            keptBuilds: [
                { label: expect.stringMatching(/^build-2 /), others: [] },
                { label: expect.stringMatching(/^build-3 /), others: [] },
            ],
        });
    });

    it('tells apart two builds of one image that differ only in their network rules', () => {
        // As on harness: tee2 has no network rules, tee3 is proxy only.
        const hexOf = (x: string) => Buffer.from(x, 'utf8').toString('hex');
        const workload = { oid: '1.3.6.1.4.1.65230.4.2', value: 'c'.repeat(64) };
        const proxy = { oid: '1.3.6.1.4.1.65230.5.3', value: hexOf(`proxy-only sha256:${'e'.repeat(64)}`) };
        const m = [{ Tdx: { mrtd: 'a'.repeat(96), rtmr1: 'b'.repeat(96), rtmr2: 'd'.repeat(96) } }];
        const tee2 = { Tee: { name: 'tee2', measurements: m, required_oids: [workload] } };
        const tee3 = { Tee: { name: 'tee3', measurements: m, required_oids: [workload, proxy] } };
        const cur = { version: 1, principals: { owner: 'Owner', tees: [tee2, tee3] }, operations: [] };
        const next = { version: 1, principals: { owner: 'Owner', tees: [tee3] }, operations: [] };
        const ans = answer(retireCard(rules(`apps.privasys.org/${av}/data/owner/mek/1`, cur, next)));
        const got = verifyVaultBatch(ans.batch_id, ans).entries.find((e) => e.operation === 'update_policy_from')?.narrowing;
        expect(got?.removed).toBe(1);
        expect(got?.removedBuilds).toEqual([{ label: expect.any(String), network: { mode: 'open' }, others: [] }]);
        expect(got?.keptBuilds).toEqual([{ label: expect.any(String), network: { mode: 'proxy-only', proxy: 'e'.repeat(64) }, others: [] }]);
        // The same code and image: only the network rules tell them apart.
        expect(got?.removedBuilds[0].label).toBe(got?.keptBuilds[0].label);
    });

    it('refuses a promote beside it', () => {
        const ans = answer([...retireCard(), entry('promote', `apps.privasys.org/${av}/zz`, PROFILE)]);
        expect(() => verifyVaultBatch(ans.batch_id, ans)).toThrow(VaultBatchRefused);
    });

    it('refuses a rules change that adds, changes or keeps everything', () => {
        const handle = `apps.privasys.org/${av}/data/owner/mek/1`;
        const cases = [
            { ...narrowed, principals: { owner: 'Owner', tees: [tee(2), tee(3), tee(4)] } },
            { ...narrowed, operations: [{ ops: ['Export'], principals: ['Owner'] }] },
            { ...narrowed, principals: { owner: 'Someone else', tees: [tee(2), tee(3)] } },
            { ...narrowed, principals: { owner: 'Owner', tees: [tee(3), tee(2)] } },
            { ...narrowed, principals: { owner: 'Owner', tees: [{ Tee: { ...tee(2).Tee, required_oids: [{ oid: 'x', value: 'y' }] } }, tee(3)] } },
            current,
        ];
        for (const next of cases) {
            const ans = answer(retireCard(rules(handle, current, next)));
            expect(() => verifyVaultBatch(ans.batch_id, ans)).toThrow(VaultBatchRefused);
        }
    });

    it("refuses another app's entry", () => {
        const ans = answer(retireCard(rules(`apps.privasys.org/${other}/data/owner/mek/1`, current, narrowed)));
        expect(() => verifyVaultBatch(ans.batch_id, ans)).toThrow(VaultBatchRefused);
    });

    it('never batches a rules change without retire_tee beside it', () => {
        const ans = answer([rules(`apps.privasys.org/${av}/data/owner/mek/1`, current, narrowed)]);
        expect(() => verifyVaultBatch(ans.batch_id, ans)).toThrow(VaultBatchRefused);
    });
});

describe('A rules change that only takes builds away', () => {
    const tee = (n: number) => ({ Tee: { name: `b${n}`, measurements: [String(n).repeat(64)] } });
    const cur = { version: 1, principals: { owner: 'Owner', tees: [tee(1), tee(2), tee(3)] }, operations: [] };
    const with_ = (tees: unknown[], extra: Record<string, unknown> = {}) => ({ ...cur, principals: { ...cur.principals, tees }, ...extra });

    it('counts the builds removed', () => {
        expect(teesRemovedOnly(cur, with_([tee(2), tee(3)]))).toBe(1);
        expect(teesRemovedOnly(cur, with_([tee(3)]))).toBe(2);
        expect(teesRemovedOnly(cur, with_([tee(1), tee(3)]))).toBe(1);
    });

    it('is not one that adds, reorders, edits, removes nothing or changes anything else', () => {
        expect(teesRemovedOnly(cur, with_([tee(2), tee(3), tee(4)]))).toBeNull();
        expect(teesRemovedOnly(cur, with_([tee(3), tee(2)]))).toBeNull();
        expect(teesRemovedOnly(cur, with_([{ Tee: { ...tee(2).Tee, name: 'x' } }, tee(3)]))).toBeNull();
        expect(teesRemovedOnly(cur, cur)).toBeNull();
        expect(teesRemovedOnly(cur, with_([tee(2), tee(3)], { version: 2 }))).toBeNull();
        expect(teesRemovedOnly(cur, { ...with_([tee(2), tee(3)]), principals: { owner: 'Other', tees: [tee(2), tee(3)] } })).toBeNull();
        expect(teesRemovedOnly(cur, null)).toBeNull();
    });
});
