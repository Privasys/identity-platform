// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * The phrase ceremony's step (a holder record statement for the new phrase):
 * it runs before the phrase is registered, an error from it changes nothing,
 * and its work is finished before the backup is wrapped. Without a step the
 * ceremony is what it always was. The backup names the holder_id only when
 * the wallet holds a record.
 */

const mockStorage = new Map<string, string>();
jest.mock('@/utils/storage', () => ({
    getItemAsync: jest.fn(async (k: string) => mockStorage.get(k) ?? null),
    setItemAsync: jest.fn(async (k: string, v: string) => void mockStorage.set(k, v)),
    deleteItemAsync: jest.fn(async (k: string) => void mockStorage.delete(k)),
}));
jest.mock('expo-crypto', () => ({
    getRandomBytes: (n: number) => Uint8Array.from({ length: n }, () => Math.floor(Math.random() * 256)),
    getRandomBytesAsync: async (n: number) => Uint8Array.from({ length: n }, () => Math.floor(Math.random() * 256)),
}));
const mockEvents: string[] = [];
const mockIdp = { legacy: false, backups: [] as string[] };
jest.mock('@/services/recovery-api', () => ({
    registerPhraseHash: jest.fn(async () => {
        if (mockIdp.legacy) throw new Error('404');
        mockEvents.push('register');
    }),
}));
jest.mock('@/services/sovereign-api', () => ({
    putSovereignBackup: jest.fn(async (_s: string, blob: string) => {
        mockEvents.push('backup');
        mockIdp.backups.push(blob);
    }),
    getSovereignBackup: jest.fn(async () => mockIdp.backups[mockIdp.backups.length - 1] ?? null),
}));

import { establishPhraseWithBackup, unwrapSovereignBackup, wrapSovereignBackup, __clearRootCacheForTests } from '@/services/sovereign';
import { generateMnemonic } from '@/services/bip39';

beforeEach(() => {
    mockStorage.clear();
    mockEvents.length = 0;
    mockIdp.legacy = false;
    mockIdp.backups = [];
    __clearRootCacheForTests();
});

const step = (log: string[] = mockEvents) => async (phrase: string) => {
    log.push(`step ${phrase.split(' ').length}`);
    return async () => {
        log.push('finish');
    };
};

it('runs exactly as before without a step', async () => {
    const r = await establishPhraseWithBackup('s', null);
    expect(Object.keys(r)).toEqual(['phrase']);
    expect(mockEvents).toEqual(['register', 'backup']);
});

it('prepares before the phrase is registered and finishes before the backup', async () => {
    const r = await establishPhraseWithBackup('s', null, step());
    expect(r.stepError).toBeUndefined();
    expect(mockEvents).toEqual(['step 24', 'register', 'finish', 'backup']);
});

it('changes nothing when the step throws', async () => {
    const cancelled = Object.assign(new Error('cancelled'), { code: 'ERR_APPROVAL_CANCELLED' });
    await expect(
        establishPhraseWithBackup('s', null, async () => {
            throw cancelled;
        }),
    ).rejects.toBe(cancelled);
    expect(mockEvents).toEqual([]);
});

it('still shows a live phrase whose step could not finish', async () => {
    const r = await establishPhraseWithBackup('s', null, async () => async () => {
        throw new Error('not kept');
    });
    expect(r.stepError).toBe('not kept');
    expect(mockEvents).toEqual(['register', 'backup']);
});

it('never falls back to a phrase made by privasys.id', async () => {
    // The hash cannot be registered: the ceremony fails, and nothing asks
    // privasys.id to make a phrase, which it could use to open the backup.
    mockIdp.legacy = true;
    await expect(establishPhraseWithBackup('s', null, step())).rejects.toThrow('404');
    expect(mockEvents).toEqual(['step 24']);
    expect(mockIdp.backups).toEqual([]);
});

describe('the backup', () => {
    it('names the holder only when the wallet holds a record', async () => {
        const phrase = (await generateMnemonic()).join(' ');
        const plain = { dataRootB64: 'AAAA', pairwiseSeedHex: null };
        expect(unwrapSovereignBackup(phrase, wrapSovereignBackup(phrase, plain))).toEqual(plain);
        const pinned = { ...plain, holderId: 'ab'.repeat(32) };
        expect(unwrapSovereignBackup(phrase, wrapSovereignBackup(phrase, pinned))).toEqual(pinned);
        // Anything else in that field is not a holder_id.
        expect(unwrapSovereignBackup(phrase, wrapSovereignBackup(phrase, { ...plain, holderId: 'nope' }))).toEqual(plain);
    });

    it('carries the holder_id this phone holds', async () => {
        mockStorage.set('privasys.holder.id', 'cd'.repeat(32));
        const r = await establishPhraseWithBackup('s', 'ff'.repeat(32));
        expect(unwrapSovereignBackup(r.phrase, mockIdp.backups[0])?.holderId).toBe('cd'.repeat(32));
    });
});
