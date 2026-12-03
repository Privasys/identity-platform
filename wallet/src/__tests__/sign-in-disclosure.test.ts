// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * The values a sign-in sends, and the patch that carries them (and the
 * email's proof) to privasys.id.
 */

jest.mock('@/utils/storage', () => ({
    getItemAsync: jest.fn(async () => null),
    setItemAsync: jest.fn(async () => undefined),
    deleteItemAsync: jest.fn(async () => undefined),
}));

jest.mock('expo-localization', () => ({
    getLocales: () => [{ languageTag: 'en-GB', languageCode: 'en', regionCode: 'GB' }],
}));

jest.mock('@/services/attribute-proofs', () => ({
    disclosureFor: jest.fn(async () => 'email-proof-jws'),
}));

jest.mock('@/services/kyc', () => ({
    discloseAttribute: jest.fn(async (_rp: string, key: string) => `token-for-${key}`),
    provePresence: jest.fn(async () => 'presence-token'),
    voucherForAttribute: jest.fn(() => undefined),
}));

jest.mock('@/services/did', () => ({
    deriveAppSub: jest.fn(async (_seed: string, site: string) => `sub-for-${site}`),
}));

import { disclosureFor } from '@/services/attribute-proofs';
import { discloseAttribute, provePresence } from '@/services/kyc';
import { PRESENCE_KEY } from '@/services/sign-in-attributes';
import {
    patchSessionAttributes,
    resolveRequestedAttributes,
    withEmailProof,
} from '@/services/sign-in-disclosure';
import type { QRPayload } from '@/services/sign-in-payload';
import type { ProfileAttribute, UserProfile } from '@/stores/profile';

function profileWith(attributes: ProfileAttribute[], extra: Partial<UserProfile> = {}): UserProfile {
    return { createdAt: 0, updatedAt: 0, attributes, ...extra } as UserProfile;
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
        ...extra,
    };
}

beforeEach(() => jest.clearAllMocks());

describe('resolving the values a sign-in sends', () => {
    const profile = profileWith(
        [attr('name', 'Alex Example', 'manual'), attr('nickname', 'alex', 'manual')],
        { pairwiseSeed: 'seed' } as Partial<UserProfile>,
    );

    it('sends the sign-in subject and only what was approved', async () => {
        const p = payload({ requestedAttributes: ['sub', 'name', 'nickname'] });
        const out = await resolveRequestedAttributes(p, profile, new Set(['name']), null, 'pairwise-sub');
        expect(out).toEqual({ sub: 'pairwise-sub', name: 'Alex Example' });
    });

    it('derives the subject per site when the sign-in gave none', async () => {
        const p = payload({ requestedAttributes: ['sub'] });
        expect(await resolveRequestedAttributes(p, profile, null, null)).toEqual({ sub: 'sub-for-client-1' });
    });

    it('omits presence without a selfie and proves it with one', async () => {
        const p = payload({ requestedAttributes: [PRESENCE_KEY] });
        expect(await resolveRequestedAttributes(p, profile, new Set([PRESENCE_KEY]), null)).toBeUndefined();
        expect(provePresence).not.toHaveBeenCalled();
        expect(await resolveRequestedAttributes(p, profile, new Set([PRESENCE_KEY]), 'selfie-b64')).toEqual({
            [PRESENCE_KEY]: 'presence-token',
        });
    });

    it('discloses a gov attribute as a token and never sends a typed value for it', async () => {
        const reqs = { age_over_18: { essential: true, assurance: 'gov' }, birthdate: { essential: true, assurance: 'gov' } };
        const p = payload({ requestedAttributes: ['birthdate'], attributeRequirements: reqs });
        const typed = profileWith([attr('birthdate', '1980-01-01', 'manual')]);
        expect(await resolveRequestedAttributes(p, typed, null, null)).toBeUndefined();
        expect(discloseAttribute).not.toHaveBeenCalled();
    });

    it('resolves nothing when nothing was requested or there is no profile', async () => {
        expect(await resolveRequestedAttributes(payload(), profile)).toBeUndefined();
        expect(await resolveRequestedAttributes(payload({ requestedAttributes: ['name'] }), null)).toBeUndefined();
    });
});

describe('the email proof', () => {
    it('rides along under the app subject', async () => {
        const body = await withEmailProof(payload(), { email: 'alex@example.test' }, 'app-sub');
        expect(body).toEqual({ email: 'alex@example.test', email_proof: 'email-proof-jws' });
        expect(disclosureFor).toHaveBeenCalledWith('email', 'alex@example.test', 'client-1', 'app-sub', 'session-1');
    });

    it('is left out without an app subject', async () => {
        const warn = jest.spyOn(console, 'warn').mockImplementation(() => undefined);
        expect(await withEmailProof(payload(), { email: 'alex@example.test' })).toEqual({ email: 'alex@example.test' });
        expect(disclosureFor).not.toHaveBeenCalled();
        warn.mockRestore();
    });

    it('is not asked for when no email is sent', async () => {
        expect(await withEmailProof(payload(), { name: 'Alex Example' }, 'app-sub')).toEqual({ name: 'Alex Example' });
        expect(disclosureFor).not.toHaveBeenCalled();
    });
});

describe('the attribute patch', () => {
    const realFetch = global.fetch;
    afterEach(() => {
        global.fetch = realFetch;
    });

    it('posts the attributes and the proof to the IdP session', async () => {
        const fetchMock = jest.fn(async () => ({ ok: true }) as Response);
        global.fetch = fetchMock as unknown as typeof fetch;
        await patchSessionAttributes(payload(), { email: 'alex@example.test' }, 'app-sub');
        expect(fetchMock).toHaveBeenCalledTimes(1);
        const [url, init] = fetchMock.mock.calls[0] as unknown as [string, RequestInit];
        expect(url).toBe('https://privasys.id/session/complete');
        expect(JSON.parse(init.body as string)).toEqual({
            session_id: 'session-1',
            attributes: { email: 'alex@example.test', email_proof: 'email-proof-jws' },
        });
    });

    it('sends nothing outside an IdP-brokered sign-in', async () => {
        const fetchMock = jest.fn();
        global.fetch = fetchMock as unknown as typeof fetch;
        await patchSessionAttributes(payload({ clientId: undefined }), { name: 'Alex Example' });
        await patchSessionAttributes(payload({ origin: 'app.example.test' }), { name: 'Alex Example' });
        await patchSessionAttributes(payload({ origin: 'privasys.id.example.test' }), { name: 'Alex Example' });
        await patchSessionAttributes(payload({ origin: '' }), { name: 'Alex Example' });
        await patchSessionAttributes(payload(), undefined);
        expect(fetchMock).not.toHaveBeenCalled();
    });
});
