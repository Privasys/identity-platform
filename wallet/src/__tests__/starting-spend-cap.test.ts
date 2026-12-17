// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

import { DEFAULT_SPEND_CAP, startingSpendCap } from '@/services/spend-api';

describe('where the spending cap starts on the card', () => {
    it('never above the default, however much the app asks for', () => {
        expect(startingSpendCap({ cap: 1_000_000_000 })).toBe(DEFAULT_SPEND_CAP);
        expect(startingSpendCap({ cap: Number.MAX_SAFE_INTEGER })).toBe(DEFAULT_SPEND_CAP);
    });

    it('at what the app asks for when that is lower', () => {
        expect(startingSpendCap({ cap: 1_000_000 })).toBe(1_000_000);
        expect(startingSpendCap({ cap: 0 })).toBe(0);
    });

    it('at the default when the app names no cap, or one that is not a number', () => {
        expect(startingSpendCap({})).toBe(DEFAULT_SPEND_CAP);
        expect(startingSpendCap(undefined)).toBe(DEFAULT_SPEND_CAP);
        expect(startingSpendCap({ cap: Number.NaN })).toBe(DEFAULT_SPEND_CAP);
        expect(startingSpendCap({ cap: '9' as unknown as number })).toBe(DEFAULT_SPEND_CAP);
    });

    it('at zero for a negative cap', () => {
        expect(startingSpendCap({ cap: -5 })).toBe(0);
    });
});
