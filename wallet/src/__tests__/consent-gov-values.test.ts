// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * A certified ID field shows, on the sign-in consent row, the value the app
 * receives; a derived answer stays proof only.
 */

jest.mock('@/utils/storage', () => ({
    getItemAsync: jest.fn(async () => null),
    setItemAsync: jest.fn(async () => undefined),
    deleteItemAsync: jest.fn(async () => undefined),
}));
jest.mock('expo-localization', () => ({
    getLocales: () => [{ languageTag: 'en-GB', languageCode: 'en', regionCode: 'GB' }],
}));

import { holderProfile } from '@/services/demo/fixtures';
import { previewValue } from '@/services/sign-in-attributes';

describe('A gov field on the sign-in consent row', () => {
    const profile = holderProfile(1_800_000_000_000);

    it('shows the certified value of birthdate_id, which the app receives', () => {
        expect(previewValue(profile, 'birthdate_id', true)).toBe('1991-06-14');
    });

    it('shows the certified names and nationality', () => {
        expect(previewValue(profile, 'given_name_id', true)).toBe('ALEX JAMIE');
        expect(previewValue(profile, 'family_name_id', true)).toBe('MORGAN');
        expect(previewValue(profile, 'nationality_id', true)).toBe('GBR');
    });

    it('keeps age_over_18 proof only: the date of birth stays in the wallet', () => {
        expect(previewValue(profile, 'age_over_18', true)).toBeUndefined();
    });
});
