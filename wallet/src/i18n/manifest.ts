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
    version: 'f6aea2e63119e5b2',
    digests: {
        'bg': '6170aeefe3d6ad6ae7ee12a431104ce04283bc5b49cf64d2048196e4092a12b9',
        'cs': 'a665f46b5938879e299f4bf6bc9fa00e16cd1f3387598e5ff7c5b12fd90123f2',
        'cy': '8e8fb42e7b862f6720c013fead58e4e1f9555ba075734d3bc448c0b6ccd8c4c1',
        'da': '7047da03c8980d826aa92b6d6709e2ef88ce3594967cc4d6da203c17a442a3ea',
        'de': 'e28051a6be7f4189f7df63c38bb312dfd719283ecdf3dec5131853937f6988f2',
        'el': 'f203980cc5635dd373e926700e2d98a0ce3618f3efe5204a23501a2b3b27cb35',
        'es': '28599d7110f24e1930947e8d5154022d6fda8a19ff028d2738fe8818ae2189f7',
        'et': '6d7f8bfd43e0226faf56782258f8733ae74b2d8f122dee609eb57c93c5e761d3',
        'fi': '5eb7eeba7ffe34982802ddcc75261465074bac9b74f1136436232bb234d5c480',
        'fr': '83a0bd1c4b43590eb45cab596015a3180460904d5d21c33d0a72455d8aa2bb60',
        'ga': 'a2bedcaa12138e5e75bd1ea6e1d6fbb84f767fa37638e10bcf9230cc79da97b5',
        'hr': '48e4431137b10f8c1c23b145b239884afbcc782661878d0c486c444007181454',
        'hu': '8ae3683dcc82242df7eebc0d6526157e143c3219dbde4d2161553ba1d7c588af',
        'it': '97c40439cebdf1d124b143b1c44864c4a9e45ca6709c58badd47fed18ce80aa5',
        'lt': '1976f4e5aa8da964b90dd9b51a6ba1b373e27d025f3b8551cf514e44d209a612',
        'lv': '207207bc996ee48a929aaea8136525e4ed4fa2cb99a7b89783dbd8dedf97f3c3',
        'mt': '7dc9c66d84580a5ef8409830acf9c2c318b2f007803dac805ead841c4c93d923',
        'nl': '94c4acba40363142abc3c17d1c09d3e9134cd8e725a59aeafb882d2ae93186ba',
        'pl': '893f72378e67da358b7d2ce002e3b18a6d3043ebac7c6d39024c925601ab0560',
        'pt': '46a6826d9abe44913c564a8b6e2341c8d7965b48718b674e8ba7ef9f7d0609bc',
        'ro': '9d62d3cb8a7ca3fc47b6b4b71f7aa9f9df19739be49aadd4a319cd35c6e4e5cd',
        'ru': 'eba39afb7cecee91ff19d2ed667d2da1bbca25030434582002fcfe9b7334a865',
        'sk': 'c79b6c7f64c66294d8491dc24d28118ce22453481a3b234fb9c4b5e003074c04',
        'sl': '708bf88ac56e53a8bfa7228a3dd92e549532e419ac426afed92c89678a0a7934',
        'sv': '56400d94a6a40cf534eeab462fff47a7f36edd6d3b2a8615f8bf660580b5f152',
    },
};
