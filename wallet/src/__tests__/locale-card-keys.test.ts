// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * The genesis card's line is in every language, and the texts of the removed
 * anchor design are in none: a card never shows a missing key, and nothing of
 * that design is left in the packs.
 */

import { readdirSync, readFileSync } from 'fs';
import { join } from 'path';

const dir = join(__dirname, '../i18n/locales');
const locales = readdirSync(dir).filter((f) => f.endsWith('.json'));
const approvals = (f: string) => (JSON.parse(readFileSync(join(dir, f), 'utf8')) as { vaultApprovals?: Record<string, unknown> }).vaultApprovals ?? {};

describe('Every locale', () => {
    it('has all 25 languages to check', () => {
        expect(locales).toHaveLength(25);
    });

    it.each(locales)('%s has the genesis card line, and no anchor or old genesis text', (f) => {
        const a = approvals(f);
        expect(typeof a.avGenesisNewKey).toBe('string');
        expect((a.avGenesisNewKey as string).length).toBeGreaterThan(0);
        expect(a.batchKindAnchor).toBeUndefined();
        expect(a.avGenesisReset).toBeUndefined();
    });
});
