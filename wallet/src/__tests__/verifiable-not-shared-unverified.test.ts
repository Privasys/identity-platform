// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * A detail that can be checked (the canonical list's "verifiable": email,
 * phone number, address, billing country) leaves the wallet only once it has
 * been checked; every other detail is shared as the holder gave it.
 */

jest.mock('expo-crypto', () => ({
    getRandomBytesAsync: jest.fn(async (n: number) => new Uint8Array(n)),
    digestStringAsync: jest.fn(async () => '0'.repeat(64)),
    CryptoDigestAlgorithm: { SHA256: 'SHA-256' },
}));
jest.mock('@/utils/storage', () => {
    const store: Record<string, string> = {};
    return {
        getItemAsync: jest.fn(async (key: string) => store[key] ?? null),
        setItemAsync: jest.fn(async (key: string, value: string) => void (store[key] = value)),
        deleteItemAsync: jest.fn(async (key: string) => void delete store[key]),
    };
});

import { ATTRIBUTE_MAP, selfAssertedValue } from '@/services/attributes';
import { getAttributeValues } from '@/services/consent';
import { useProfileStore, type ProfileAttribute, type UserProfile } from '@/stores/profile';

const checked = { verifier: 'privasys-attribute-verifier', verifierDisplayName: 'Privasys', method: 'card_check' as const, assurance: 'provider' as const, verifiedAt: 1, proof: '{"payload":"e30","signatures":[]}' };
const attr = (key: string, value: string, verified: boolean): ProfileAttribute =>
    ({ key, label: key, value, source: verified ? 'provider' : 'manual', ...(verified ? { verifications: [checked] } : {}) }) as ProfileAttribute;

function profileWith(attributes: ProfileAttribute[]): UserProfile {
    const profile = {
        avatarUri: '', locale: 'en-GB', did: 'did:key:z1', canonicalDid: 'did:web:privasys.id:users:1', pairwiseSeed: 'seed',
        linkedProviders: [], attributes, createdAt: 0, updatedAt: 0,
    } as unknown as UserProfile;
    useProfileStore.setState({ profile });
    return profile;
}

const CHECKABLE = ['phone_number', 'address', 'billing_country'];

it('the canonical list marks exactly email, phone number, address and billing country as checkable', () => {
    const verifiable = Object.values(ATTRIBUTE_MAP).filter((a) => a.verifiable).map((a) => a.key).sort();
    expect(verifiable).toEqual(['address', 'billing_country', 'email', 'phone_number']);
});

describe.each(CHECKABLE)('%s', (key) => {
    it('is withheld while unchecked, on sign-in and on a data request', () => {
        const p = profileWith([attr(key, 'typed', false)]);
        expect(selfAssertedValue(p, key)).toBeUndefined();
        expect(getAttributeValues([key])[key]).toBeUndefined();
    });

    it('is shared once checked, and the checked value is the one shared', () => {
        const p = profileWith([attr(key, 'typed', false), attr(key, 'confirmed', true)]);
        expect(selfAssertedValue(p, key)).toBe('confirmed');
        expect(getAttributeValues([key])[key]).toBe('confirmed');
    });
});

it('a detail that cannot be checked is shared as the holder gave it', () => {
    const p = profileWith([attr('nickname', 'Ada', false)]);
    expect(selfAssertedValue(p, 'nickname')).toBe('Ada');
    expect(getAttributeValues(['nickname']).nickname).toBe('Ada');
});
