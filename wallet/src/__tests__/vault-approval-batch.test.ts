// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

import {
    dashedAppId,
    describeVaultHandle,
    groupVaultBatch,
    reachedEndOfList,
    VaultBatchRefused,
    verifyVaultBatch,
    type VaultBatchRefusal,
} from '@/services/vault-approval-batch';
import { answer, entry, PROFILE, promotes } from './fixtures/vault-batch';

function refusal(requested: string, a: unknown): VaultBatchRefusal | 'accepted' {
    try {
        verifyVaultBatch(requested, a);
        return 'accepted';
    } catch (e) {
        if (e instanceof VaultBatchRefused) return e.reason;
        throw e;
    }
}

const listed = () => answer(promotes());
const ID = listed().batch_id;

describe('a list of promotes', () => {
    it('is accepted, in order, with the recomputed challenge and the vaults\' build', () => {
        const batch = verifyVaultBatch(ID, listed());
        expect(batch.options.publicKey.challenge).toBe(ID);
        expect(batch.entries.map((e) => e.handle)).toEqual(promotes().map((e) => e.handle));
        expect(batch.builds).toHaveLength(1);
    });
});

describe('a list that does not hash to the challenge is refused', () => {
    const tamper = (change: (a: Record<string, any>) => void) => {
        const a = listed();
        change(a);
        return refusal(ID, a);
    };

    it.each([
        ['a swapped handle', (a: Record<string, any>) => { a.entries[2].handle = a.entries[2].handle.replace('v1', 'v2'); }],
        ['a changed measurement', (a: Record<string, any>) => { a.entries[1].measurement_digest = 'a'.repeat(64); }],
        ['a changed policy version', (a: Record<string, any>) => { a.entries[0].policy_version = 4; }],
        ['a changed nonce', (a: Record<string, any>) => { a.entries[0].nonce = 'BBBBBBBBBBBBBBBBBBBBBB'; }],
        ['a changed vault_op', (a: Record<string, any>) => { a.entries[0].vault_op = a.entries[1].vault_op; }],
        ['a changed operation', (a: Record<string, any>) => { a.entries[1].operation = 'revoke_pending'; }],
        ['a changed expiry', (a: Record<string, any>) => { a.exp += 60; }],
    ])('%s', (_name, change) => {
        expect(tamper(change)).not.toBe('accepted');
    });
    it('a dropped entry', () => {
        expect(tamper((a) => { a.entries.pop(); })).toBe('binding');
    });
    it('a changed label', () => {
        expect(tamper((a) => { a.label = 'Routine maintenance'; })).toBe('binding');
    });
    it('a reordered list', () => {
        expect(tamper((a) => { a.entries.reverse(); })).toBe('order');
    });
    it('a challenge other than the list', () => {
        expect(tamper((a) => { a.options.publicKey.challenge = 'A'.repeat(43); })).toBe('challenge');
    });
    it('an answer for another batch', () => {
        expect(refusal('A'.repeat(43), listed())).toBe('binding');
    });
});

describe('a self-consistent list is still refused when', () => {
    it('it is out of canonical order', () => {
        const a = answer(promotes().reverse());
        expect(refusal(a.batch_id, a)).toBe('order');
    });
    it('it names an entry twice', () => {
        const list = promotes();
        const a = answer([list[0], list[1], list[1]]);
        expect(refusal(a.batch_id, a)).toBe('order');
    });
    it.each(['export', 'delete', 'update_policy', 'update_policy_from', 'create'])('it asks for %j', (operation) => {
        const list = promotes();
        list[1] = entry(operation, list[1].handle, PROFILE);
        const a = answer(list);
        expect(refusal(a.batch_id, a)).not.toBe('accepted');
    });
    it('an entry has no binding', () => {
        const list = promotes();
        const { binding: _gone, ...bare } = list[1];
        const a = answer([list[0], bare, list[2]]);
        expect(refusal(a.batch_id, a)).toBe('malformed');
    });
    it('it holds more than 32 entries', () => {
        const many = Array.from({ length: 33 }, (_, i) => entry('promote', `apps.privasys.org/${'ab'.repeat(16)}/k${String(i).padStart(2, '0')}`, PROFILE));
        const a = answer(many);
        expect(refusal(a.batch_id, a)).toBe('malformed');
    });
    it('it is empty', () => {
        const a = answer([]);
        expect(refusal(a.batch_id, a)).toBe('malformed');
    });
    it.each(['two\nlines', ' padded', 'hidden\u202emark', 'x'.repeat(121)])('the label is %j', (label) => {
        const a = answer(promotes(), {}, label);
        expect(refusal(a.batch_id, a)).toBe('malformed');
    });
    it('a handle holds a line break', () => {
        const list = promotes();
        list[2].handle = `${list[2].handle}\npromote x`;
        const a = answer(list);
        expect(refusal(a.batch_id, a)).toBe('malformed');
    });
    it('a measurement is not lowercase hex', () => {
        const list = promotes();
        list[0] = entry('promote', list[0].handle, 'A'.repeat(64));
        const a = answer(list);
        expect(refusal(a.batch_id, a)).toBe('malformed');
    });
    it('a policy version is too large to be exact', () => {
        const list = promotes();
        list[0].policy_version = 2 ** 53;
        const a = answer(list);
        expect(refusal(a.batch_id, a)).not.toBe('accepted');
    });
});

describe('what reaches the card', () => {
    it('carries nothing of the initiator-written context but a promote\'s version id, as a question', () => {
        const list = promotes();
        list[0].context = { app_name: 'Payroll', summary: 'Nothing to see' };
        list[1].context = { version_id: '5C464728-4EC7-4FF7-8EF8-816602D3CAEC' };
        const batch = verifyVaultBatch(ID, answer(list));
        expect(JSON.stringify(batch)).not.toContain('Payroll');
        expect(JSON.stringify(batch)).not.toContain('Nothing to see');
        expect(batch.entries[1].versionIdHint).toBe('5c464728-4ec7-4ff7-8ef8-816602d3caec');
    });

    it('sorts by UTF-8 bytes, as the identity provider does', () => {
        // U+1F600 comes first in UTF-16 units, but after U+FF5E in UTF-8 bytes.
        const a = answer([entry('promote', 'k/\uff5e', PROFILE), entry('promote', 'k/\u{1f600}', PROFILE)]);
        expect(refusal(a.batch_id, a)).toBe('accepted');
    });
});

describe('describeVaultHandle', () => {
    const app = 'ab'.repeat(16);

    it.each([
        [`app:${app}:policy`, { kind: 'policy', appId: app }],
        [`apps.privasys.org/${app}/storage-kek/v1`, { kind: 'storage', appId: app }],
        [`apps.privasys.org/${app}/registry-cred/default`, { kind: 'registry', appId: app }],
        [`apps.privasys.org/${app}/session-encpub/00aa/e12`, { kind: 'session', appId: app }],
        [`apps.privasys.org/${app}/data/owner/mek/1`, { kind: 'data', appId: app }],
        [`apps.privasys.org/${app}/manager/data/v1`, { kind: 'host', enclaveId: app }],
        [`apps.privasys.org/${app}/f5/derive`, { kind: 'derive', appId: app }],
        [`apps.privasys.org/${app}/anchors/issuance-0011223344556677`, { kind: 'anchor', appId: app, name: 'issuance-0011223344556677' }],
    ])('%s', (handle, want) => {
        expect(describeVaultHandle(handle)).toEqual(want);
    });

    it.each(['app:drive:policy', 'apps.privasys.org/drive/storage-kek/v1', `example.org/${app}/storage-kek/v1`, `apps.privasys.org/${app}/new-kind/v1`, `apps.privasys.org/${app}/anchors/Bad Name`, `apps.privasys.org/${app}/f5/derive/x`])(
        'names no app for %s',
        (handle) => {
            expect(describeVaultHandle(handle)).toEqual({ kind: 'other' });
        },
    );

    it('writes an app id the way the control plane does', () => {
        expect(dashedAppId('0123456789abcdef0123456789abcdef')).toBe('01234567-89ab-cdef-0123-456789abcdef');
    });
});

describe('groupVaultBatch', () => {
    const a = 'aa'.repeat(16);
    const b = 'bb'.repeat(16);
    const host = 'cc'.repeat(16);
    const entry = (handle: string) => ({
        operation: 'promote' as const,
        handle,
        measurementDigest: 'd'.repeat(64),
        policyVersion: 1,
        vaultOp: handle,
    });

    it('puts every entry in one group per app, the host first, unknown shapes last', () => {
        const list = [
            entry(`app:${b}:policy`),
            entry(`apps.privasys.org/${a}/storage-kek/v1`),
            entry('example.org/thing'),
            entry(`apps.privasys.org/${b}/registry-cred/default`),
            entry(`apps.privasys.org/${host}/manager/data/v1`),
            entry(`apps.privasys.org/${b}/storage-kek/v1`),
        ];
        const groups = groupVaultBatch(list);
        expect(groups.map((g) => [g.subject, g.id, g.entries.map((e) => e.handle)])).toEqual([
            ['host', host, [`apps.privasys.org/${host}/manager/data/v1`]],
            ['app', b, [`app:${b}:policy`, `apps.privasys.org/${b}/registry-cred/default`, `apps.privasys.org/${b}/storage-kek/v1`]],
            ['app', a, [`apps.privasys.org/${a}/storage-kek/v1`]],
            ['other', undefined, ['example.org/thing']],
        ]);
        expect(groups.flatMap((g) => g.entries)).toHaveLength(list.length);
    });

    it('gives an app its version only when all its promotes name the same one', () => {
        const v1 = '11111111-1111-4111-8111-111111111111';
        const v2 = '22222222-2222-4222-8222-222222222222';
        const hinted = (handle: string, versionIdHint?: string) => ({ ...entry(handle), versionIdHint });
        const groups = groupVaultBatch([
            hinted(`apps.privasys.org/${a}/storage-kek/v1`, v1),
            hinted(`apps.privasys.org/${a}/registry-cred/default`, v1),
            hinted(`apps.privasys.org/${b}/storage-kek/v1`, v1),
            hinted(`apps.privasys.org/${b}/registry-cred/default`, v2),
            hinted(`apps.privasys.org/${host}/manager/data/v1`, v1),
        ]);
        const of = (id: string) => groups.find((g) => g.id === id)!;
        expect(of(a).versionIdHint).toBe(v1);
        expect(of(b).versionIdHint).toBeUndefined();
        expect(of(host).versionIdHint).toBeUndefined();
    });

    it('keeps two unknown handles apart', () => {
        expect(groupVaultBatch([entry('x/1'), entry('x/2')])).toHaveLength(2);
    });
});

describe('reachedEndOfList', () => {
    it('is false before the first layout', () => {
        expect(reachedEndOfList({ offsetY: 0, viewportHeight: 0, contentHeight: 0 })).toBe(false);
        expect(reachedEndOfList({ offsetY: 0, viewportHeight: 600, contentHeight: 0 })).toBe(false);
    });
    it('is true at once for a list that fits', () => {
        expect(reachedEndOfList({ offsetY: 0, viewportHeight: 600, contentHeight: 400 })).toBe(true);
    });
    it('is false part of the way down a long list', () => {
        expect(reachedEndOfList({ offsetY: 900, viewportHeight: 600, contentHeight: 2000 })).toBe(false);
    });
    it('is true at the end of a long list', () => {
        expect(reachedEndOfList({ offsetY: 1400, viewportHeight: 600, contentHeight: 2000 })).toBe(true);
    });
});
