// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * The recovery phrase never leaves the phone. Recovery sends only its hash,
 * the one privasys.id already stores, and nothing asks privasys.id to make a
 * phrase: whoever sees a phrase can derive the key of the backup under it.
 */

jest.mock('expo-crypto', () => ({ getRandomBytesAsync: async (n: number) => new Uint8Array(n) }));

import * as fs from 'fs';
import * as path from 'path';

import { phraseHashOf } from '../services/bip39';
import { beginRecovery } from '../services/recovery-api';

const PHRASE =
    'abandon ability able about above absent absorb abstract absurd abuse access accident ' +
    'account accuse achieve acid acoustic acquire across act action actor actress actual';

describe('recovery', () => {
    const realFetch = global.fetch;
    afterEach(() => {
        global.fetch = realFetch;
    });

    it('sends the phrase hash and nothing of the phrase', async () => {
        const sent: { url: string; body: string }[] = [];
        global.fetch = jest.fn(async (url: unknown, init?: { body?: unknown }) => {
            sent.push({ url: String(url), body: String(init?.body ?? '') });
            return new Response(JSON.stringify({ request_id: 'r', user_id: 'u', status: 'approved' }), { status: 200 });
        }) as unknown as typeof fetch;

        await beginRecovery(`  ${PHRASE.toUpperCase()} `);

        expect(sent).toHaveLength(1);
        expect(sent[0].url).toMatch(/\/recovery\/begin$/);
        expect(JSON.parse(sent[0].body)).toEqual({ phrase_hash: phraseHashOf(PHRASE) });
        for (const word of PHRASE.split(' ')) expect(sent[0].body.toLowerCase()).not.toContain(word);
    });

    it('never asks privasys.id for a phrase', () => {
        const src = path.join(__dirname, '..');
        const read = (f: string) => fs.readFileSync(path.join(src, f), 'utf8');
        expect(read('services/recovery-api.ts')).not.toMatch(/phrase\/regenerate|regenerateRecoveryPhrase|recovery_phrase:/);
        expect(read('services/sovereign.ts')).not.toMatch(/regenerateRecoveryPhrase|serverMintedPhrase/);
        // No screen falls back to a phrase a registration returned.
        for (const f of ['routes/recover-account.tsx', 'routes/account-recovery.tsx', 'routes/secure-wallet.tsx']) {
            expect(read(f)).not.toMatch(/establishPhraseWithBackup\([^)]*recoveryPhrase/);
            expect(read(f)).not.toMatch(/= result\.recoveryPhrase/);
        }
    });
});
