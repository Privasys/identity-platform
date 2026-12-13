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
    version: '6ce96f71c25a3f39',
    digests: {
        'bg': 'c0d43ed403f7291ccf2c2f7286e76e47929f8270f422e989691ff57ad16d7f24',
        'cs': '11d8329c47cf9ed1e25f1819e60b00827cf84b75ca7228aa9d0bacf125b647fb',
        'cy': '03d2bd04eea9edb23b6ef880a3d52346df04251c333f6af959ce8e9524b1eda6',
        'da': '232812c101afe08d756ead708660d4f009128664ff2b13c4674cd58613e16c8d',
        'de': '794d9b312f044229f7735d9becdf11f4056743a2b621faa179a8cbfb40b37ce7',
        'el': '48407d38b49cc7b45273ae2a1a674240c1c8a03d07a0f8cd53f22430cc1a1378',
        'es': '16816065dd4a80a1c54b9cd656546e20e44fca377cafb3970cdab72c60539e24',
        'et': '2d59e7c205fc2177ccd71b24c17e73c39ead522744b699f2672c580b32890f3f',
        'fi': 'b5b3c97ca019c54ec3967c5530b89c2f36e23d04923922711c40094822ef25db',
        'fr': '63c83e4717771dd2955594bf00e30d33e90533809f807eb3683d9c71956c18e5',
        'ga': '4b20e01e28ce85d81256fa47a96c3fc683f8b95d13b5e3db5f37e5ea0125cb6e',
        'hr': 'a396bf05e4d6d2d74c0e9dcac3bbc8876808bf789642622df8532065e6875006',
        'hu': '8c562fd3e384e69a8329284610fba78e9b6985d4a5c67204e6bcc09f49f5066d',
        'it': '59e9b49f8e0817a7a2fd38812f8493404e2e97fe2a3fc909e41d95417149fbd6',
        'lt': '454325ce6be1bbfceefdf15ee4aa90c2369d7e985c2c29ac9e2f34e52535f313',
        'lv': '99c0a5a7ddda284e0c120f6cb3ffd1a2ad66b4113c31fe448408e93af5494270',
        'mt': '0d86f789b16c1802f38b2ef11ddc9618fcfd21e180932785f153e0b915a7fccd',
        'nl': 'c82c9b388cf1a7dbccb320c7f199a63726bd239ad3870e6aa5769e3010253481',
        'pl': 'cedd328ea230cf735634132a21708be5f62b12ad889d0bc6f3628263f942df6d',
        'pt': '0715d1e0ea837cf4db4e5341374badb1870960a0ac26998e7eeedc7fbbaa6d2f',
        'ro': 'bacc400c93c2eae77f0173ad2c794105e77cfb9673faa781be74cfc734e73ebe',
        'sk': 'be2edae0d1cdaa18b6e4f3acaac074cb4a259f7f9a4d5e3b30e4dc50aedf8422',
        'sl': '3e194e7e79cca9e917dc471a9ce49073f5bc33bec1bd855ac15a29040b5c94e3',
        'sv': 'c8fe82a7f09e954e171810e8c3f3ab9ea4d0a967d47c806137b54ca37da6dc87',
    },
};
