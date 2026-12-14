// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * How a consent or approval screen names an app: a name holding characters
 * that are not seen is replaced by the host it was reached at, marked.
 */

jest.mock('@/utils/storage', () => ({
    getItemAsync: jest.fn(async () => null),
    setItemAsync: jest.fn(async () => undefined),
    deleteItemAsync: jest.fn(async () => undefined),
}));
jest.mock('expo-localization', () => ({
    getLocales: () => [{ languageTag: 'en-GB', languageCode: 'en', regionCode: 'GB' }],
}));
jest.mock('@/services/release-provenance', () => ({ publicApiGet: jest.fn() }));

import { publicApiGet } from '@/services/release-provenance';
import { fetchStoreListing } from '@/services/store-listing';
import { appNameOrHost, HIDDEN_MARK } from '@/utils/hidden-chars';

const HOST = 'privasys-drive.apps.privasys.org';
const RLO_NAME = '‮evird sysavirP‬';
const ZERO_WIDTH_NAME = 'Privasys​Drive';

describe('An app name on a consent screen', () => {
    it('is replaced by the host, marked, when it holds U+202E and U+202C', () => {
        expect(appNameOrHost(RLO_NAME, HOST)).toBe(`${HIDDEN_MARK}${HOST}`);
    });

    it('is replaced by the host, marked, when it holds a zero-width space', () => {
        expect(appNameOrHost(ZERO_WIDTH_NAME, HOST)).toBe(`${HIDDEN_MARK}${HOST}`);
    });

    it('is shown as it is when ordinary', () => {
        expect(appNameOrHost('Privasys Drive', HOST)).toBe('Privasys Drive');
        expect(appNameOrHost('Café Zürich', HOST)).toBe('Café Zürich');
    });

    it('is undefined when there is none', () => {
        expect(appNameOrHost(undefined, HOST)).toBeUndefined();
        expect(appNameOrHost('', HOST)).toBeUndefined();
    });
});

describe('A store listing', () => {
    const listing = (name: string, developer = 'Privasys') => ({
        slug: 'privasys-drive',
        name,
        developer,
        category: '',
        tagline: '',
        description: '',
        icon_url: '',
    });

    it('names the host, marked, for a name with bidi controls', async () => {
        (publicApiGet as jest.Mock).mockResolvedValueOnce(listing(RLO_NAME));
        expect((await fetchStoreListing(HOST))?.name).toBe(`${HIDDEN_MARK}${HOST}`);
    });

    it('names the host, marked, for a name with a zero-width character', async () => {
        (publicApiGet as jest.Mock).mockResolvedValueOnce(listing(ZERO_WIDTH_NAME));
        expect((await fetchStoreListing(HOST))?.name).toBe(`${HIDDEN_MARK}${HOST}`);
    });

    it('writes out a publisher name with hidden characters, marked', async () => {
        (publicApiGet as jest.Mock).mockResolvedValueOnce(listing('Privasys Drive', '‮sysavirP'));
        expect((await fetchStoreListing(HOST))?.developer).toBe(`${HIDDEN_MARK}\\u202esysavirP`);
    });

    it('keeps an ordinary name and publisher as they are', async () => {
        (publicApiGet as jest.Mock).mockResolvedValueOnce(listing('Privasys Drive'));
        const got = await fetchStoreListing(HOST);
        expect(got?.name).toBe('Privasys Drive');
        expect(got?.developer).toBe('Privasys');
    });
});
