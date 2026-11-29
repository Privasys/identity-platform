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
/** A valid 24-word phrase, as an older privasys.id would mint one. */
const mockServerPhrase = `${'abandon '.repeat(23)}art`;
const mockEvents: string[] = [];
const mockIdp = { legacy: false, backups: [] as string[] };
jest.mock('@/services/recovery-api', () => ({
    registerPhraseHash: jest.fn(async () => {
        if (mockIdp.legacy) throw new Error('404');
        mockEvents.push('register');
    }),
    regenerateRecoveryPhrase: jest.fn(async () => {
        mockEvents.push('server-phrase');
        return { phrase: mockServerPhrase };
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
    const r = await establishPhraseWithBackup('s', null, null);
    expect(Object.keys(r)).toEqual(['phrase']);
    expect(mockEvents).toEqual(['register', 'backup']);
});

it('prepares before the phrase is registered and finishes before the backup', async () => {
    const r = await establishPhraseWithBackup('s', null, null, step());
    expect(r.stepError).toBeUndefined();
    expect(mockEvents).toEqual(['step 24', 'register', 'finish', 'backup']);
});

it('changes nothing when the step throws', async () => {
    const cancelled = Object.assign(new Error('cancelled'), { code: 'ERR_APPROVAL_CANCELLED' });
    await expect(
        establishPhraseWithBackup('s', null, null, async () => {
            throw cancelled;
        }),
    ).rejects.toBe(cancelled);
    expect(mockEvents).toEqual([]);
});

it('still shows a live phrase whose step could not finish', async () => {
    const r = await establishPhraseWithBackup('s', null, null, async () => async () => {
        throw new Error('not kept');
    });
    expect(r.stepError).toBe('not kept');
    expect(mockEvents).toEqual(['register', 'backup']);
});

it('runs the step again after a server-minted phrase, which is live already', async () => {
    mockIdp.legacy = true;
    const r = await establishPhraseWithBackup('s', null, null, step());
    expect(r.phrase).toBe(mockServerPhrase);
    // What was prepared for the phrase that was never registered is dropped.
    expect(mockEvents).toEqual(['step 24', 'server-phrase', 'step 24', 'finish', 'backup']);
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
        const r = await establishPhraseWithBackup('s', null, 'ff'.repeat(32));
        expect(unwrapSovereignBackup(r.phrase, mockIdp.backups[0])?.holderId).toBe('cd'.repeat(32));
    });
});
