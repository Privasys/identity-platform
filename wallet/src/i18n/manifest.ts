// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * GENERATED FILE — do not edit by hand.
 * Regenerate with `npm run i18n:manifest` after changing any locale pack.
 *
 * This is the trust root for downloaded locale packs. i18n/packs.ts refuses
 * any pack whose SHA-256 is not listed here, so a compromised CDN cannot
 * rewrite the copy on a consent screen. See i18n/packs.ts for the reasoning.
 */

export interface I18nManifest {
    /** Content-derived version; also the pack URL path segment. */
    readonly version: string;
    /** tag -> hex SHA-256 of that pack's bytes, exactly as served. */
    readonly digests: Readonly<Record<string, string>>;
}

export const I18N_MANIFEST: I18nManifest = {
    version: '85800141f10df84f',
    digests: {
        'bg': '1ad97d3a5d56f6aba92346cd5977c85230818a11f0093c803e0f86490e607afd',
        'cs': '742d895517b4e822461d8a802d93d1d946dc94d2aa7f6885fc7d51f461a9c645',
        'cy': 'a795426d94aa283ba97ab55dfef2177990648764eab4a0eea4477e385f7fd0e2',
        'da': '54fa537e6e0edb31c66f777df53c51b9d5f3a8907600d4e8b71dd999b2096055',
        'de': 'f9489cfd6c17551f61cd8e0a0da281d8c26f2dc3ca19a4bff0fc0779372a44e1',
        'el': 'bd3133dca2522affc50d2ae27284fee891f49b439b401cabc797f072ed121c67',
        'es': '910fc58f047ed5cebfaa4416e18de125240f66d4288c5ac2f522cf0ab1b804f8',
        'et': 'db2d5ebbe7e6164c80536cc925be1f10ef7812b73d5bc79c88170b9eb922b71d',
        'fi': 'd32218f6cc40d4757d79665815675385d282ca78adaf1bb6821c4ec78f8c5680',
        'fr': 'fa2d34a176a81fa68550a6ae085eddac462e60d2277f4cd1e197d157aa7a5323',
        'ga': '6bc4f811eb19037b645d158eb40d29ecbaedeee200364879ccc776421becde42',
        'hr': 'b5748b66c6fa54480cbeaf204c7c7a525816a97b17406a25de760da60afa9afb',
        'hu': '21c14361773ce9d0a6acc809ceaab40d70e7411cad86e927da5b5a67d8549067',
        'it': 'f70eecba84749d9fc8cd11ee335803148e62c32b89bd3c096145e55a48ea7784',
        'lt': '9ec74eee73ae689de1b651e03c52fa9145359b5c5a17a396f7aeeeb65809bd37',
        'lv': 'd2ed7b0dd54c0fb0fe913bd05f47f85c65ffee975df4443016bfd45f7cb034dd',
        'mt': '34310d915d0c935665bd17b0434c8f442f7ab776d458188430003c1973b7996d',
        'nl': '415ad3e5b0d9d13df3bf8b03cc4d8be8321ad9ca22c6f2c53006a5eebf71a8fa',
        'pl': 'a32d6fa8e2bffe3a32805a37356cfc999514b41ff9eedab9395e9292ba9eb211',
        'pt': '098f294f288fd6afdcc327d9c26a0e89301e91baca3a88f0af2d49175001647c',
        'ro': '0924ea6c00815c639c1f75936c6850f53f480b9663bf6030ea1b211013315590',
        'sk': 'ad1d5f66c3ad3ff4885ce4302efe72f494eab08eb8c975892a7cc582f18e47c5',
        'sl': '03ea34bd32cdc401da67e71ddb202b0511d3b33644728f2633b65caafeaa26d9',
        'sv': '34cae00b2cd6db22718346cb3c384befcda4bb8658d5ca4ffe15dbc600930c20',
    },
};
