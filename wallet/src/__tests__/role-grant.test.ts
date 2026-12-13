// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * The role-grant card signs only what it shows: the display digest and the
 * challenge are rebuilt on the phone and checked against privasys.id's, with
 * a vector printed by privasys.id's own roleGrantDisplay and roleGrantBinding
 * (idp/internal/fido2/role_grant.go).
 */

jest.mock('@/services/fido2', () => ({ signBoundApproval: jest.fn() }));
jest.mock('@/utils/storage', () => ({
    getItemAsync: jest.fn(async () => null),
    setItemAsync: jest.fn(async () => undefined),
    deleteItemAsync: jest.fn(async () => undefined),
}));

import { createHash } from 'crypto';
import { readFileSync } from 'fs';
import { join } from 'path';

import {
    bindingChallenge,
    checkBegin,
    displayDigestV2,
    exporterRole,
    fpShort,
    lookalikeGrants,
    personLine,
    refusalKey,
    RoleGrantMismatch,
    RoleGrantRefused,
    ROLE_GRANT_TEXT,
    shownName,
    showable,
    type RoleGrantBegin,
    type RoleGrantItem,
} from '@/services/role-grant';

/** privasys.id's vector for the binding: grant-1 for app-123, approve, expiring at 1800000300, over this display digest. */
const SERVER_DISPLAY = 'b554696a33c921218af67d70e53f0767afb0e6c504cb83df93ef0589a4b62ab2';
const SERVER_CHALLENGE = 'XBpjP7ixwUCaZuHige1Bp2tR8PeIGlGey2DUP_4FngI';

// privasys.id's format vector for a fingerprint (key privasys-test-key, scope
// app-team/privasys-platform/0123abcd, user fedcba98…): the same value
// privasys.id's own test checks.
const FP = 'jzqzib5jsdywlc3incr733cxbecapddewsmgxaj5yc6iggcu';
const DISPLAY = displayDigestV2('Example app', 'Alice Example', FP, ROLE_GRANT_TEXT);

const item: RoleGrantItem = {
    id: 'grant-1',
    user_id: 'granter-sub',
    app_id: 'app-123',
    app_name: 'Example app',
    grantee: '1a2b3c4d5e6f',
    grantee_name: 'Alice Example',
    granter: 'granter-sub',
    role: 'export',
    text: ROLE_GRANT_TEXT,
    expires_at: 1800000300,
    account_fp: FP,
};

/** A begin as privasys.id answers one (display v2), with its challenge rebuilt over the result. */
function begin(extra: Partial<RoleGrantBegin> = {}): RoleGrantBegin {
    const b: RoleGrantBegin = {
        options: { publicKey: { challenge: '', allowCredentials: [{ type: 'public-key', id: 'cred' }] } },
        grant: 'grant-1',
        user_id: 'granter-sub',
        audience: 'privasys-platform',
        app_id: 'app-123',
        app_name: 'Example app',
        role: 'privasys-platform:app:app-123:exporter',
        grantee: '1a2b3c4d5e6f',
        grantee_name: 'Alice Example',
        granter: 'granter-sub',
        text: ROLE_GRANT_TEXT,
        display: 'v2',
        account_fp: FP,
        display_digest: DISPLAY,
        decision: 'approve',
        expires_at: 1800000300,
    };
    b.options.publicKey.challenge = bindingChallenge(b, DISPLAY);
    return { ...b, ...extra };
}

describe('display v2: the account fingerprint', () => {
    // privasys.id's format vector (key privasys-test-key, scope app-team/privasys-platform/0123abcd,
    // user fedcba98…): the same value privasys.id's own test checks.
    const v2item = item;
    const v2display = DISPLAY;
    const v2begin = begin;

    it('hashes the domain, the names, the full fingerprint and the sentence', () => {
        const want = createHash('sha256')
            .update(`privasys-role-grant/v1/display/v2\nExample app\nAlice Example\n${FP}\n${ROLE_GRANT_TEXT}`)
            .digest('hex');
        expect(v2display).toBe(want);
    });

    it('shows the fingerprint by its short form, in place of the account id', () => {
        expect(fpShort(FP)).toBe('jzqzib5j…yc6iggcu');
        expect(personLine(v2item)).toBe('Alice Example · jzqzib5j…yc6iggcu');
    });

    it('shows only a fingerprint in privasys.id\'s exact form', () => {
        expect(showable(v2item)).toBe(true);
        // 52 characters (the old form, whose last character held 1 bit) is malformed now.
        for (const bad of [FP.slice(1), FP + 'a', FP + 'aaaa', FP.toUpperCase(), FP.replace('j', '1'), FP.replace('j', '=')]) {
            expect(showable({ ...item, account_fp: bad })).toBe(false);
        }
    });

    it('signs a v2 begin that carries the same fingerprint', () => {
        const b = v2begin();
        expect(checkBegin(v2item, b, 'approve')).toBe(b.options.publicKey.challenge);
    });

    it('signs only display v2: never a begin without it, nor a card without a fingerprint', () => {
        expect(() => checkBegin(item, begin({ display: undefined }), 'approve')).toThrow(RoleGrantMismatch);
        expect(() => checkBegin(item, begin({ display: 'v1' }), 'approve')).toThrow(RoleGrantMismatch);
        const { account_fp: _fp, ...noFp } = item;
        expect(() => checkBegin(noFp, begin(), 'approve')).toThrow(RoleGrantMismatch);
    });

    it('asks privasys.id for display v2 on every begin', () => {
        const src = readFileSync(join(__dirname, '../services/role-grant.ts'), 'utf8');
        expect(src).toMatch(/body: JSON\.stringify\(\{ decision, display: 'v2' \}\)/);
    });

    it('refuses another fingerprint, a malformed one, or a digest over another', () => {
        const other = 'a'.repeat(48);
        expect(() => checkBegin(v2item, v2begin({ account_fp: other }), 'approve')).toThrow(RoleGrantMismatch);
        expect(() => checkBegin(v2item, v2begin({ account_fp: FP.slice(1) }), 'approve')).toThrow(RoleGrantMismatch);
        const wrong = displayDigestV2('Example app', 'Alice Example', other, ROLE_GRANT_TEXT);
        expect(() => checkBegin(v2item, v2begin({ display_digest: wrong }), 'approve')).toThrow(RoleGrantMismatch);
    });

    it('warns on a grant privasys.id marks as looking like another team member', () => {
        expect([...lookalikeGrants([{ ...v2item, lookalike: true }])]).toEqual(['grant-1']);
        expect([...lookalikeGrants([{ ...v2item, lookalike: false }])]).toEqual([]);
    });
});

describe('the binding', () => {
    it('rebuilds privasys.id’s challenge over a display digest', () => {
        expect(bindingChallenge(begin(), SERVER_DISPLAY)).toBe(SERVER_CHALLENGE);
        expect(exporterRole('privasys-platform', 'app-123')).toBe('privasys-platform:app:app-123:exporter');
    });

    it('accepts a begin that matches the card, and returns the challenge to sign', () => {
        const challenge = begin().options.publicKey.challenge;
        expect(checkBegin(item, begin(), 'approve')).toBe(challenge);
        // privasys.id sends the challenge unpadded; padding is not a difference.
        expect(checkBegin(item, begin({ options: { publicKey: { challenge: `${challenge}=` } } }), 'approve')).toBe(challenge);
    });

    it.each<[string, Partial<RoleGrantBegin>]>([
        ['another grant', { grant: 'grant-2' }],
        ['another account', { user_id: 'someone' }],
        ['another app', { app_id: 'app-999' }],
        ['another app name', { app_name: 'Other app' }],
        ['another grantee', { grantee: '9f8e7d6c5b4a' }],
        ['another grantee name', { grantee_name: 'Alice Exarnple' }],
        ['another granter', { granter: 'someone' }],
        ['another sentence', { text: 'can do anything' }],
        ['the other decision', { decision: 'decline' }],
        ['another role', { role: 'privasys-platform:app:app-123:owner' }],
        ['a later expiry than the card', { expires_at: 1800000301 }],
        ['a display digest it did not show', { display_digest: '00'.repeat(32) }],
        ['a challenge other than the binding', { options: { publicKey: { challenge: 'AAAA' } } }],
    ])('refuses to sign %s', (_n, change) => {
        expect(() => checkBegin(item, begin(change), 'approve')).toThrow(RoleGrantMismatch);
    });

    it('refuses a decline begin for an approve, and the other way round', () => {
        expect(() => checkBegin(item, begin(), 'decline')).toThrow(RoleGrantMismatch);
    });
});

describe('what the card shows', () => {
    it('shows only the export role, with the fixed sentence and a fingerprint', () => {
        expect(showable(item)).toBe(true);
        expect(showable({ ...item, role: 'owner' })).toBe(false);
        expect(showable({ ...item, text: 'can do anything' })).toBe(false);
        const { account_fp: _fp, ...noFp } = item;
        expect(showable(noFp)).toBe(false);
    });

    it('puts the fingerprint beside the name, in the code that draws the card', () => {
        const src = readFileSync(join(__dirname, '../components/RoleGrantCard.tsx'), 'utf8');
        expect(src).toMatch(/\{personLine\(item\)\}/);
        expect(src).toMatch(/\{shownName\(item\.app_name\)\}/);
        expect(personLine({ grantee_name: 'Alice', account_fp: FP })).toBe('Alice · jzqzib5j…yc6iggcu');
    });

    it('writes out hidden characters in a name, marked', () => {
        expect(shownName('Alice')).toBe('Alice');
        expect(shownName('Ali\u202Ece')).toBe('⚠ Ali\\u202ece');
        expect(personLine({ grantee_name: 'Bob\u200B', account_fp: FP })).toBe('⚠ Bob\\u200b · jzqzib5j…yc6iggcu');
    });

    it('warns on a waiting grant whose person shares a name or an end of the id with another', () => {
        const g = (id: string, grantee: string, grantee_name: string): RoleGrantItem => ({ ...item, id, grantee, grantee_name });
        const a = g('a', '1a2b3c4d' + '0'.repeat(16) + 'aaaaaaaa', 'Alice');
        const sameStart = g('b', '1a2b3c4d' + '1'.repeat(16) + 'bbbbbbbb', 'Mallory');
        const sameName = g('c', 'cccccccc' + '2'.repeat(16) + 'cccccccc', 'alice');
        const sameEnd = g('d', 'dddddddd' + '3'.repeat(16) + 'aaaaaaaa', 'Eve');
        const apart = g('e', 'eeeeeeee' + '4'.repeat(16) + 'eeeeeeee', 'Zed');
        expect([...lookalikeGrants([a, sameStart])].sort()).toEqual(['a', 'b']);
        expect([...lookalikeGrants([a, sameName])].sort()).toEqual(['a', 'c']);
        expect([...lookalikeGrants([a, sameEnd])].sort()).toEqual(['a', 'd']);
        expect([...lookalikeGrants([a, apart])]).toEqual([]);
        // Two grants for the same person are not lookalikes.
        expect([...lookalikeGrants([a, { ...a, id: 'a2' }])]).toEqual([]);
        // A name that differs only by a hidden character is the same name.
        expect([...lookalikeGrants([a, g('f', 'ffffffff' + '5'.repeat(16) + 'ffffffff', 'Ali\u200Bce')])].sort()).toEqual(['a', 'f']);
    });

    it('says what each refusal means', () => {
        expect(refusalKey(new RoleGrantMismatch('x'))).toBe('roleGrants.mismatch');
        expect(refusalKey(new RoleGrantRefused('answered', ''))).toBe('roleGrants.refusedAnswered');
        expect(refusalKey(new RoleGrantRefused('expired', ''))).toBe('roleGrants.refusedExpired');
        expect(refusalKey(new RoleGrantRefused('authority_lost', ''))).toBe('roleGrants.refusedAuthorityLost');
        expect(refusalKey(new RoleGrantRefused('not_on_team', ''))).toBe('roleGrants.refusedNotOnTeam');
        expect(refusalKey(new RoleGrantRefused('not_found', ''))).toBe('roleGrants.refusedNotFound');
        expect(refusalKey(new Error('network'))).toBe('roleGrants.failed');
    });
});
