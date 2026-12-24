// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * The card for a change of a key's rules that removes one of two builds of one
 * image, which differ only in their network rules (OID 5.3), as on harness:
 * it names the build removed and the build kept, each with its network rules,
 * and never says nothing else changes. Network rules the wallet does not know
 * are a warning.
 */

jest.mock('@expo/vector-icons/Ionicons', () => 'Ionicons');
jest.mock('react-native', () => ({
    Platform: { OS: 'ios', select: (o: Record<string, unknown>) => o.ios },
    ScrollView: 'ScrollView',
    StyleSheet: { create: (x: unknown) => x },
    View: 'View',
}));
jest.mock('react-i18next', () => ({
    useTranslation: () => ({
        t: (k: string, o?: Record<string, unknown>) => (o ? `${k}(${Object.values(o).join('|')})` : k),
    }),
}));
jest.mock('@/components/Themed', () => ({ Text: 'Text', usePalette: () => ({ warnText: 'warn' }) }));

import { createElement as h } from 'react';
import TestRenderer, { act, type ReactTestInstance, type ReactTestRenderer } from 'react-test-renderer';

import { VaultPolicyRows } from '@/components/VaultPolicyRows';

const hexOf = (x: string) => Buffer.from(x, 'utf8').toString('hex');
const WORKLOAD = { oid: '1.3.6.1.4.1.65230.4.2', value: 'c'.repeat(64) };
const PROXY = { oid: '1.3.6.1.4.1.65230.5.3', value: hexOf(`proxy-only sha256:${'e'.repeat(64)}`) };
const m = [{ Tdx: { mrtd: 'a'.repeat(96), rtmr1: 'b'.repeat(96), rtmr2: 'd'.repeat(96) } }];
const tee = (oids: unknown[]) => ({ Tee: { name: 'x', measurements: m, attestation_servers: [], required_oids: oids } });
const policy = (tees: unknown[]) => ({ version: 1, principals: { owner: 'Owner', tees }, operations: [], lifecycle: { ttl_seconds: 1 } });

function texts(r: ReactTestRenderer, testID: string): string[] {
    const root = r.root.findByProps({ testID });
    return root.findAllByType('Text' as never).map((n) => [n.props.children].flat().join('')).filter((s) => s !== 'vaultApprovals.policyBuilds');
}

function render(current: unknown, next: unknown): ReactTestRenderer {
    let r!: ReactTestRenderer;
    act(() => {
        r = TestRenderer.create(h(VaultPolicyRows, { currentPolicy: current, newPolicy: next, showFullRules: true }));
    });
    return r;
}

describe('retiring the build with no network rules', () => {
    it('names the build removed and the one kept, each with its network rules', () => {
        const r = render(policy([tee([WORKLOAD]), tee([WORKLOAD, PROXY])]), policy([tee([WORKLOAD, PROXY])]));
        const removed = texts(r, 'vault-policy-builds-removed');
        const kept = texts(r, 'vault-policy-builds-kept');
        expect(removed).toEqual([expect.stringMatching(/^vaultApprovals\.policyBuildRemoved\(.* · vaultApprovals\.network: vaultApprovals\.networkOpen\)$/)]);
        expect(kept).toEqual([
            expect.stringMatching(/^vaultApprovals\.policyBuildKept\(.* · vaultApprovals\.network: vaultApprovals\.networkProxyOnly sha256:e{16}\)$/),
        ]);
        // The removal is the whole difference, and it is on screen: "nothing
        // else" follows what is listed, never an empty list.
        const all = texts(r, 'vault-policy-changes');
        expect(all[all.length - 1]).toBe('vaultApprovals.policyNothingElse');
        expect(all.length).toBeGreaterThan(2);
        expect(r.root.findAllByProps({ testID: 'vault-build-warn' })).toHaveLength(0);
    });

    it('marks network rules it does not know as a warning', () => {
        const odd = tee([WORKLOAD, { ...PROXY, value: hexOf('open') }]);
        const r = render(policy([odd, tee([WORKLOAD, PROXY])]), policy([tee([WORKLOAD, PROXY])]));
        expect(texts(r, 'vault-policy-builds-removed')).toEqual([expect.stringContaining('vaultApprovals.networkUnrecognised')]);
        expect(r.root.findAllByProps({ testID: 'vault-build-warn' }).length).toBeGreaterThan(0);
    });

    it('never says nothing else changes when the bound rules differ but no fact shows it', () => {
        const base = policy([tee([WORKLOAD, PROXY])]);
        const r = render(base, { ...base, principals: { ...base.principals, auditors: [] } });
        const all = texts(r, 'vault-policy-changes');
        expect(all).toContain('vaultApprovals.policyOtherChanges');
        expect(all).not.toContain('vaultApprovals.policyNothingElse');
    });
});

describe('a promote to a version with no network rules', () => {
    // Required here so the mocks above apply to it.
    const { PromoteEgressRows } = require('@/components/PromoteEgressRows');
    const show = (egress: unknown) => {
        let r!: ReactTestRenderer;
        act(() => {
            r = TestRenderer.create(h(PromoteEgressRows, { egress, rowStyle: {}, labelStyle: {}, valueStyle: {} }));
        });
        return (id: string) => r.root.findAllByProps({ testID: id }).length > 0;
    };

    // "Open" is the line itself, in plain text: no warning sentence for an app
    // that never had rules, so the warnings that matter stand out.
    it('says open plainly from the bound profile, with no warning', () => {
        let r!: ReactTestRenderer;
        act(() => {
            r = TestRenderer.create(h(PromoteEgressRows, { egress: { mode: 'open', drops: false }, rowStyle: {}, labelStyle: {}, valueStyle: {} }));
        });
        const shown = r.root.findAllByType(require('@/components/Themed').Text).map((n: ReactTestInstance) => n.props.children);
        expect(shown).toContain('vaultApprovals.networkOpen');
        expect(r.root.findAllByProps({ name: 'warning-outline' })).toHaveLength(0);
        expect(r.root.findAllByProps({ testID: 'promote-egress-none' })).toHaveLength(0);
        expect(r.root.findAllByProps({ testID: 'promote-egress-drops' })).toHaveLength(0);
    });

    it('warns when a relayed current profile was proxy only', () => {
        const has = show({ mode: 'open', drops: true });
        expect(has('promote-egress-drops')).toBe(true);
    });

    it('warns on a value it does not know', () => {
        let r!: ReactTestRenderer;
        act(() => {
            r = TestRenderer.create(h(PromoteEgressRows, { egress: { mode: 'unrecognised', drops: false }, rowStyle: {}, labelStyle: {}, valueStyle: {} }));
        });
        expect(r.root.findAllByProps({ name: 'warning-outline' }).length).toBeGreaterThan(0);
    });

    it('says nothing of the kind for a proxy-only version', () => {
        const has = show({ mode: 'proxy-only', drops: false });
        expect(has('promote-egress-none')).toBe(false);
        expect(has('promote-egress-drops')).toBe(false);
    });
});
