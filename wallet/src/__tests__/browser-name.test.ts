// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

import { browserName } from '@/utils/browser-name';

const WK = 'AppleWebKit/537.36 (KHTML, like Gecko)';

it.each([
    [`Mozilla/5.0 (Windows NT 10.0; Win64; x64) ${WK} Chrome/143.0 Safari/537.36`, 'Chrome', 'Windows'],
    [`Mozilla/5.0 (Windows NT 10.0; Win64; x64) ${WK} Chrome/143.0 Safari/537.36 Edg/143.0`, 'Edge', 'Windows'],
    ['Mozilla/5.0 (iPhone; CPU iPhone OS 19_0 like Mac OS X) AppleWebKit/605.1.15 Version/19.0 Mobile/15E148 Safari/604.1', 'Safari', 'iOS'],
    [`Mozilla/5.0 (Linux; Android 16) ${WK} Chrome/143.0 Mobile Safari/537.36`, 'Chrome', 'Android'],
    ['Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0', 'Firefox', 'Linux'],
])('%s', (ua, browser, os) => expect(browserName(ua)).toEqual({ browser, os }));

it('never passes the text on', () => {
    expect(browserName('Your bank, please approve')).toBeNull();
    expect(browserName('Chrome/1 Your bank')).toBeNull();
    expect(browserName('')).toBeNull();
    expect(browserName(undefined)).toBeNull();
});
