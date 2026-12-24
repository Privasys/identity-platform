// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * An app policy's card lines: the vault builds the bound document pins, always,
 * and from the relayed policy in force only lines that add (removed in orange,
 * added plain). A missing or unreadable policy in force adds nothing.
 */

jest.mock('@expo/vector-icons/Ionicons', () => 'Ionicons');
jest.mock('react-native', () => ({
    StyleSheet: { create: (x: unknown) => x },
    View: 'View',
}));
jest.mock('react-i18next', () => ({
    useTranslation: () => ({
        t: (k: string, o?: Record<string, unknown>) => (o ? `${k}(${Object.values(o).join('|')})` : k),
    }),
}));
jest.mock('@/components/Themed', () => ({ Text: 'Text', usePalette: () => ({ warnText: 'warn', textSecondary: 'grey' }) }));
const mockProd = jest.fn();
const mockDev = jest.fn();
jest.mock('@/services/vault-reshare', () => ({
    vaultReleaseFor: (b: string) => mockProd(b),
    devVaultReleaseFor: (b: string) => mockDev(b),
}));

import { createElement as h } from 'react';
import TestRenderer, { act, type ReactTestInstance, type ReactTestRenderer } from 'react-test-renderer';

import { appPolicyView, constellationBuilds } from '@/services/app-policy-view';

const A = 'a'.repeat(64);
const B = 'b'.repeat(64);
const doc = (o: Record<string, unknown>) => JSON.stringify({ v: 1, app_id: '0'.repeat(32), seq: 2, ...o });

describe('appPolicyView', () => {
    it('reads the builds from the bound document as the runtime does', () => {
        expect(constellationBuilds({ mrenclave: A.toUpperCase(), builds: [B, ' ', A] })).toEqual([A, B]);
        expect(constellationBuilds({})).toBeNull();
        expect(constellationBuilds(undefined)).toBeNull();
    });

    it('names a removed vault build from the policy in force', () => {
        const v = appPolicyView(doc({ constellation: { mrenclave: A } }), doc({ constellation: { mrenclave: A, builds: [B] } }));
        expect(v.builds).toEqual([A]);
        expect(v.changes.builds).toEqual({ added: [], removed: [B] });
    });

    it('adds nothing when the policy in force is missing or unreadable', () => {
        for (const cur of [undefined, null, '', 'not json', '[1]', 42]) {
            const v = appPolicyView(doc({ constellation: { mrenclave: A }, owners: ['x'], domains: [] }), cur);
            expect(v.builds).toEqual([A]);
            expect(v.changes).toEqual({});
        }
    });

    it('treats a field the document leaves out as kept, as the runtime merges it', () => {
        const v = appPolicyView(doc({}), doc({ constellation: { mrenclave: A }, owners: ['x'], domains: ['a.example'], allowed_callers: { x: 1 } }));
        expect(v.builds).toBeNull();
        expect(v.changes).toEqual({});
    });

    it('takes an explicit empty domains list as removing them all', () => {
        const v = appPolicyView(doc({ domains: [] }), doc({ domains: ['A.example'] }));
        expect(v.changes.domains).toEqual({ added: [], removed: ['a.example'] });
    });

    it('names owners added and removed', () => {
        const v = appPolicyView(doc({ owners: ['y'] }), doc({ owners: ['x'] }));
        expect(v.changes.owners).toEqual({ added: ['y'], removed: ['x'] });
    });

    it('flags allowed callers that differ, and not ones that only reorder keys', () => {
        expect(appPolicyView(doc({ allowed_callers: { a: 1, b: [2] } }), doc({ allowed_callers: { b: [2], a: 1 } })).changes.callers).toBeUndefined();
        expect(appPolicyView(doc({ allowed_callers: { a: 1 } }), doc({ allowed_callers: { a: 2 } })).changes.callers).toBe(true);
    });

    it('shows nothing for a document it cannot read', () => {
        expect(appPolicyView('not json', doc({}))).toEqual({ builds: null, changes: {} });
    });
});

describe('AppPolicyRows', () => {
    const { AppPolicyRows } = require('@/components/AppPolicyRows');
    const render = async (document: string, currentDocument?: unknown) => {
        let r!: ReactTestRenderer;
        await act(async () => {
            r = TestRenderer.create(h(AppPolicyRows, { document, currentDocument }));
        });
        const texts = (id: string) =>
            r.root.findAllByProps({ testID: id }).map((n: ReactTestInstance) => n.findByType('Text' as never).props.children as string);
        const warned = (id: string) =>
            r.root.findAllByProps({ testID: id }).every((n: ReactTestInstance) => n.findAllByType('Ionicons' as never).length > 0);
        return { texts, warned };
    };

    beforeEach(() => {
        mockProd.mockReset();
        mockDev.mockReset();
    });

    it('names each pinned build by its release, and a removed one in orange', async () => {
        mockProd.mockImplementation(async (b: string) => (b === A ? { version: 'v0.66.0', url: '' } : b === B ? { version: 'v0.67.0', url: '' } : null));
        const r = await render(doc({ constellation: { mrenclave: A } }), doc({ constellation: { mrenclave: A, builds: [B] } }));
        expect(r.texts('app-policy-build')).toEqual([expect.stringContaining('vaultApprovals.vaultReleaseName(v0.66.0)')]);
        expect(r.texts('app-policy-build-removed')).toEqual([expect.stringContaining('v0.67.0')]);
        expect(r.warned('app-policy-build-removed')).toBe(true);
        expect(r.warned('app-policy-build')).toBe(false);
    });

    it('marks a build no release has as not recognised, in orange', async () => {
        mockProd.mockResolvedValue(null);
        mockDev.mockResolvedValue(null);
        const r = await render(doc({ constellation: { mrenclave: A } }));
        expect(r.texts('app-policy-build')).toEqual([expect.stringContaining('vaultApprovals.networkUnrecognised')]);
        expect(r.warned('app-policy-build')).toBe(true);
    });

    it('marks a dev build as not for production, in orange', async () => {
        mockProd.mockResolvedValue(null);
        mockDev.mockResolvedValue({ version: 'v0.67.0', url: '', dev: true });
        const r = await render(doc({ constellation: { mrenclave: A } }));
        expect(r.texts('app-policy-build')).toEqual([expect.stringContaining('vaultApprovals.policyVaultBuildDev(v0.67.0)')]);
        expect(r.warned('app-policy-build')).toBe(true);
    });

    it('says a document with no constellation keeps the builds in force', async () => {
        const r = await render(doc({}));
        expect(r.texts('app-policy-builds-kept')).toEqual(['vaultApprovals.policyVaultBuildsKept']);
    });
});
