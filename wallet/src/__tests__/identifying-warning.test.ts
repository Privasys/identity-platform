// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * The consent screen warns when what the holder shares tells the app who they
 * are: from the wallet's own copy of the canonical attributes only, a key it
 * does not know counting as identifying, and following the rows switched on.
 */

jest.mock('@expo/vector-icons/Ionicons', () => 'Ionicons');
jest.mock('react-native', () => ({ View: 'View', StyleSheet: { create: (x: unknown) => x } }));
jest.mock('expo-localization', () => ({ getLocales: () => [{ languageTag: 'en-GB' }] }));
jest.mock('react-native-safe-area-context', () => ({ useSafeAreaInsets: () => ({ top: 0, bottom: 0 }) }));
jest.mock('react-i18next', () => ({
    useTranslation: () => ({ t: (k: string, o?: Record<string, unknown>) => (o?.app ? `${k}:${o.app}` : k) }),
}));
jest.mock('@/components/Themed', () => ({ Text: 'Text', usePalette: () => ({}) }));
jest.mock('@/components/connect/RequestFacts', () => ({ RequestFacts: () => null }));
const mockSeen: (string | undefined)[] = [];
jest.mock('@/components/DataRequestConsent', () => ({
    DataRequestConsent: (props: { warning?: string }) => {
        mockSeen.push(props.warning);
        return null;
    },
}));

import { createElement as h } from 'react';
import TestRenderer, { act } from 'react-test-renderer';

import { SignInStep } from '@/components/connect/SignInStep';
import { ATTRIBUTE_MAP, CANONICAL_ATTRIBUTES, identifyingWarning } from '@/services/attributes';

const ALONE = ['email', 'phone_number', 'address', 'name', 'given_name', 'family_name', 'nickname', 'picture', 'picture_id', 'document_number', 'personal_number', 'given_name_id', 'family_name_id'];
const COMBINED = ['birthdate', 'birthdate_id', 'place_of_birth'];

describe('what sharing tells an app about who the holder is', () => {
    it('marks exactly the agreed keys in the bundled canonical file', () => {
        const marked = (v: string) => CANONICAL_ATTRIBUTES.filter((a) => a.identifies === v).map((a) => a.key).sort();
        expect(marked('alone')).toEqual([...ALONE].sort());
        expect(marked('combined')).toEqual([...COMBINED].sort());
    });

    it.each(ALONE)('warns for %s on its own, and with anything else', (key) => {
        expect(identifyingWarning([key])).toBe('alone');
        expect(identifyingWarning(['age_over_18', key, 'birthdate'])).toBe('alone');
    });

    it.each(COMBINED)('does not warn for %s alone, but does with any other detail', (key) => {
        expect(identifyingWarning([key])).toBeNull();
        expect(identifyingWarning([key, 'holder_present'])).toBeNull();
        expect(identifyingWarning([key, 'nationality'])).toBe('combined');
        expect(identifyingWarning([key, 'age_over_18'])).toBe('combined');
    });

    it('does not warn for details that do not identify', () => {
        expect(identifyingWarning([])).toBeNull();
        expect(identifyingWarning(['age_over_18', 'age_over_21', 'age_band', 'document_valid', 'nationality', 'nationality_id', 'sex', 'issuing_state', 'doc_expiry', 'locale', 'billing_country', 'document_type', 'holder_present'])).toBeNull();
    });

    it('counts a key the bundled file does not know as identifying, whatever it is called', () => {
        expect(identifyingWarning(['loyalty_card'])).toBe('alone');
        expect(identifyingWarning(['age_over_18', 'toString'])).toBe('alone');
        expect(identifyingWarning(['__proto__'])).toBe('alone');
    });

    it('counts a value of the flag this wallet does not know as identifying', () => {
        const before = ATTRIBUTE_MAP.locale.identifies;
        ATTRIBUTE_MAP.locale.identifies = 'partly';
        try {
            expect(identifyingWarning(['locale'])).toBe('alone');
        } finally {
            ATTRIBUTE_MAP.locale.identifies = before;
        }
    });
});

describe('the sign-in screen', () => {
    const item = (key: string, essential = false) => ({ key, label: key, essential, gov: false, hasValue: true }) as any;
    const qr = { mode: 'sign-in', rpId: 'privasys.id', appName: 'Shop', clientId: 'shop' } as any;
    const draw = (items: any[], selected: string[]) =>
        h(SignInStep, {
            qr,
            items,
            selected: new Set(selected),
            onToggle: () => undefined,
            remember: false,
            onRememberChange: () => undefined,
            onDeny: () => undefined,
            onApprove: () => undefined,
        });

    beforeEach(() => {
        mockSeen.length = 0;
    });

    it('follows the rows switched on as the holder toggles them, essential ones included', () => {
        const items = [item('age_over_18', true), item('email'), item('birthdate')];
        let r!: TestRenderer.ReactTestRenderer;
        act(() => {
            r = TestRenderer.create(draw(items, []));
        });
        // Only the essential age check: nothing that identifies.
        expect(mockSeen.at(-1)).toBeUndefined();
        act(() => r.update(draw(items, ['birthdate'])));
        // birthdate with the essential age check: identifying in combination.
        expect(mockSeen.at(-1)).toBe('consent.identifiesCombined');
        act(() => r.update(draw(items, ['birthdate', 'email'])));
        expect(mockSeen.at(-1)).toBe('consent.identifiesAlone:Shop');
        act(() => r.update(draw(items, [])));
        expect(mockSeen.at(-1)).toBeUndefined();
    });

    it('warns for an essential identifying detail even when nothing is switched on', () => {
        act(() => {
            TestRenderer.create(draw([item('family_name_id', true)], []));
        });
        expect(mockSeen.at(-1)).toBe('consent.identifiesAlone:Shop');
    });
});
