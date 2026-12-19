// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * The card of a site with no registered client: its domain, its host beneath,
 * always "Not registered with Privasys", and the development line only for a
 * site on this computer. The names show exactly as privasys.id stated them.
 */

jest.mock('@expo/vector-icons/Ionicons', () => 'Ionicons');
jest.mock('react-native', () => ({ StyleSheet: { create: (x: unknown) => x }, View: 'View' }));
jest.mock('react-i18next', () => ({ useTranslation: () => ({ t: (k: string) => k }) }));
jest.mock('@/components/Themed', () => ({ Text: 'Text', usePalette: () => ({}) }));

import { createElement as h } from 'react';
import TestRenderer, { act, type ReactTestRenderer } from 'react-test-renderer';

import { OriginSiteFacts } from '@/components/connect/OriginSiteFacts';

function render(site: { domain: string; host: string; development: boolean }) {
    let r!: ReactTestRenderer;
    act(() => {
        r = TestRenderer.create(h(OriginSiteFacts, { site }));
    });
    const text = (id: string) => [r.root.findByProps({ testID: id }).props.children].flat().join('');
    const has = (id: string) => r.root.findAllByProps({ testID: id }).length > 0;
    return { r, text, has };
}

describe('the card of a site with no registered client', () => {
    it('shows the domain, the host and that it is not registered', () => {
        const { text, has } = render({ domain: 'xn--pple-43d.com', host: 'login.xn--pple-43d.com', development: false });
        expect(text('origin-site-domain')).toBe('xn--pple-43d.com');
        expect(text('origin-site-host')).toBe('login.xn--pple-43d.com');
        expect(has('origin-site-unregistered')).toBe(true);
        expect(has('origin-site-development')).toBe(false);
    });

    it('says a site on this computer is a development site', () => {
        const { has } = render({ domain: 'localhost', host: 'localhost:5173', development: true });
        expect(has('origin-site-unregistered')).toBe(true);
        expect(has('origin-site-development')).toBe(true);
    });
});
