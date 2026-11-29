// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * The sign-in attribute decisions: what is missing, what blocks the sign-in,
 * what the consent checklist offers and starts ticked, and how a presence
 * receipt reads.
 */

jest.mock('@/utils/storage', () => {
    const store: Record<string, string> = {};
    return {
        getItemAsync: jest.fn(async (key: string) => store[key] ?? null),
        setItemAsync: jest.fn(async (key: string, value: string) => {
            store[key] = value;
        }),
        deleteItemAsync: jest.fn(async (key: string) => {
            delete store[key];
        }),
    };
});

jest.mock('expo-localization', () => ({
    getLocales: () => [{ languageTag: 'en-GB', languageCode: 'en', regionCode: 'GB' }],
}));

import {
    buildConsentPlan,
    consentKeyFor,
    decodeDisclosurePayload,
    defaultConsentSelection,
    getMissingAttributes,
    getRequiredMissing,
    isEssential,
    PRESENCE_KEY,
    presenceOutcome,
    undeliveredEssentials,
} from '@/services/sign-in-attributes';
import type { QRPayload } from '@/services/sign-in-payload';
import { useConsentStore } from '@/stores/consent';
import type { ProfileAttribute, UserProfile } from '@/stores/profile';
import { bytesToBase64url } from '@/utils/encoding';

function profileWith(attributes: ProfileAttribute[]): UserProfile {
    return { createdAt: 0, updatedAt: 0, attributes } as UserProfile;
}

function attr(key: string, value: string, source: ProfileAttribute['source']): ProfileAttribute {
    return { key, label: key, value, source };
}

function payload(extra: Partial<QRPayload> = {}): QRPayload {
    return {
        origin: 'privasys.id',
        sessionId: 'session-1',
        rpId: 'privasys.id',
        brokerUrl: 'wss://broker.example.test',
        clientId: 'client-1',
        appName: 'Example',
        ...extra,
    };
}

/** An SD-JWT style disclosure whose payload is `body`; the signature is not read. */
function disclosure(body: object): string {
    const enc = (o: object) => bytesToBase64url(new TextEncoder().encode(JSON.stringify(o)));
    return `${enc({ alg: 'ES256' })}.${enc(body)}.sig~`;
}

describe('which attributes block a sign-in', () => {
    it('follows the IdP essential flag when it sends one', () => {
        const reqs = { nickname: { essential: true, assurance: 'any' }, email: { essential: false, assurance: 'any' } };
        expect(isEssential('nickname', reqs)).toBe(true);
        expect(isEssential('email', reqs)).toBe(false);
    });

    it('falls back to email and name without the flag', () => {
        expect(isEssential('email')).toBe(true);
        expect(isEssential('name')).toBe(true);
        expect(isEssential('nickname')).toBe(false);
        expect(getRequiredMissing(['email', 'nickname', 'name'])).toEqual(['email', 'name']);
    });
});

describe('what the holder is missing', () => {
    it('skips the subject, unknown keys and derived insights', () => {
        const p = payload({ requestedAttributes: ['sub', 'not_a_real_key', 'document_valid', 'name'] });
        expect(getMissingAttributes(p, profileWith([]))).toEqual(['name']);
    });

    it('counts a value the holder stored as present', () => {
        const p = payload({ requestedAttributes: ['name'] });
        expect(getMissingAttributes(p, profileWith([attr('name', 'Alex Example', 'manual')]))).toEqual([]);
    });

    it('never counts a typed value against a gov requirement', () => {
        const p = payload({
            requestedAttributes: ['birthdate'],
            attributeRequirements: { birthdate: { essential: true, assurance: 'gov' } },
        });
        expect(getMissingAttributes(p, profileWith([attr('birthdate', '1980-01-01', 'manual')]))).toEqual(['birthdate']);
        expect(getMissingAttributes(p, profileWith([attr('birthdate', '1980-01-01', 'document')]))).toEqual([]);
    });

    it('reports nothing when nothing was requested', () => {
        expect(getMissingAttributes(payload(), null)).toEqual([]);
    });
});

describe('essentials a resolved set does not carry', () => {
    it('ignores the subject, presence and optional attributes', () => {
        const p = payload({ requestedAttributes: ['sub', 'email', 'name', 'nickname', PRESENCE_KEY] });
        expect(undeliveredEssentials(p, { name: 'Alex Example' })).toEqual(['email']);
        expect(undeliveredEssentials(p, { name: 'Alex Example', email: 'alex@example.test' })).toEqual([]);
        expect(undeliveredEssentials(p, undefined)).toEqual(['email', 'name']);
    });
});

describe('the consent checklist', () => {
    it('lists an essential with no value, drops an optional one, and never lists the subject', () => {
        const p = payload({ requestedAttributes: ['sub', 'name', 'nickname'] });
        const plan = buildConsentPlan(p, profileWith([]));
        expect(plan.map((i) => i.key)).toEqual(['name']);
        expect(plan[0]).toMatchObject({ essential: true, hasValue: false, gov: false });
    });

    it('previews a self-asserted value it will send raw', () => {
        const p = payload({ requestedAttributes: ['name'] });
        const plan = buildConsentPlan(p, profileWith([attr('name', 'Alex Example', 'manual')]));
        expect(plan[0]).toMatchObject({ key: 'name', hasValue: true, preview: 'Alex Example' });
    });

    it('offers presence as gov and always available, with no preview', () => {
        const p = payload({ requestedAttributes: [PRESENCE_KEY] });
        const [item] = buildConsentPlan(p, profileWith([]));
        expect(item).toMatchObject({ key: PRESENCE_KEY, gov: true, hasValue: true });
        expect(item.preview).toBeUndefined();
    });

    it('keys consent on the client, or on the app name and RP without one', () => {
        expect(consentKeyFor(payload())).toBe('client-1');
        expect(consentKeyFor(payload({ clientId: undefined }))).toBe('Example@privasys.id');
    });
});

describe('the ticks a fresh checklist starts from', () => {
    const plan = [
        { key: 'name', label: 'Name', essential: true, gov: false, hasValue: true },
        { key: 'nickname', label: 'Nickname', essential: false, gov: false, hasValue: true },
        { key: 'age_over_18', label: '18 or older', essential: false, gov: true, hasValue: true },
    ];

    it('turns essentials and undecided plain attributes on, gov ones off', () => {
        const sel = defaultConsentSelection(plan, payload({ clientId: 'fresh-client' }), null);
        expect([...sel].sort()).toEqual(['name', 'nickname']);
    });

    it('restores what the holder chose last time', () => {
        const consent = useConsentStore.getState();
        consent.addRecord({
            id: 'r1',
            rpId: 'decided-client',
            origin: 'privasys.id',
            requestedAttributes: ['nickname', 'age_over_18'],
            approvedAttributes: ['age_over_18'],
            deniedAttributes: ['nickname'],
            decision: 'partial',
            persistent: true,
            teeType: 'none',
            enclaveMeasurement: '',
            codeHash: '',
            consentedAt: 1,
            expiresAt: 0,
        });
        consent.setStandingConsent({
            rpId: 'decided-client',
            attributes: ['age_over_18'],
            enclaveMeasurement: '',
            codeHash: '',
            grantedAt: 1,
        });
        const sel = defaultConsentSelection(plan, payload({ clientId: 'decided-client' }), null);
        expect([...sel].sort()).toEqual(['age_over_18', 'name']);
    });
});

describe('reading a presence receipt', () => {
    const asked = payload({ requestedAttributes: [PRESENCE_KEY] });

    it('is no outcome when presence was not asked for', () => {
        expect(presenceOutcome(payload({ requestedAttributes: ['name'] }), {}, true)).toBeNull();
    });

    it('is no outcome when the holder skipped, and final when the check could not run', () => {
        expect(presenceOutcome(asked, {}, false)).toBeNull();
        expect(presenceOutcome(asked, {}, true)).toBe('failed-final');
    });

    it('reads an affirmation and the two kinds of failure receipt', () => {
        expect(presenceOutcome(asked, { [PRESENCE_KEY]: disclosure({ value: true }) }, true)).toBe('affirmed');
        expect(
            presenceOutcome(asked, { [PRESENCE_KEY]: disclosure({ value: false, failure: { retryable: true } }) }, true),
        ).toBe('failed-retryable');
        expect(
            presenceOutcome(asked, { [PRESENCE_KEY]: disclosure({ value: false, failure: {} }) }, true),
        ).toBe('failed-final');
    });

    it('decodes nothing from a token that is not one', () => {
        expect(decodeDisclosurePayload('not-a-token')).toBeNull();
        expect(presenceOutcome(asked, { [PRESENCE_KEY]: 'not-a-token' }, true)).toBeNull();
    });
});
