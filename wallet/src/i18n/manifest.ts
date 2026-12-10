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
    version: '5b532d09e5982474',
    digests: {
        'bg': '485aab3a343cec1a8b8fddd70c15e9a793335f524b9d23283fae0a1ab90c13be',
        'cs': 'f030393c49518381011dca2b17688c83a95b2078bcf91da89c0fe755821751d9',
        'cy': 'e3d4230be1103b7c3fb46f86462d27c37e4aa83088377610ad25b6580289261e',
        'da': '76fc8bf226ab868ac9540c86d7ef7e53d44a5012be41f123b421871d11c4f617',
        'de': '2f6511b96aeffd6cf6b450fcde57d187ce074753b2f4c8fbf3872f9c9896b29c',
        'el': 'e9c9c5486c6b75a8b8c53eccdf76c6a02012ea9dd59f7636afd99909d1624639',
        'es': '4c5aad1f6b228b09c19b7089893da31e4a4e17858b6cb2a643fe26bc247b4dd3',
        'et': 'd175666bdfcfec8ad865056cf7ad20bb56cf1db9f9b6de83e8d81c6748b40c95',
        'fi': '0a70ccec6311e64e89930dac637bc67231b15959460fb4172e4dcdc169a354e2',
        'fr': '51a5e8efb610007e4cb3da741c76f494d08c21326285d6babcd37f6850161088',
        'ga': 'ce65317c221356b697cb394f0a2ed2e3404b398e33f2f5a3599223385af1e800',
        'hr': '21d37be4f6820f3356c0fa99804ed99dae8e673539b3a2297e77a6a4ee7f5f39',
        'hu': 'cb9f54bf078c8fdcc625fadcc7cda38d2ab140647f4cd441e9d9447667aa3fe0',
        'it': 'f2dbfcc1f3c01e6566f4dd9c11f147607254bdd5d92cb1def29e632e8c43ceff',
        'lt': 'e54646a4119d1043a4b28c352b1cf0cdb2949364a604286f03d1639a4ffd1e5a',
        'lv': '9f2fb962781f89770aa4900f66733e1819c1faf1ef4958b2134b8a78468286ef',
        'mt': '759a593db0015c58b82c5801bd46c5d3099d04e8e9d7bceb85baf873d515d6aa',
        'nl': 'c4d49d146af9bfb03e207acdadfd093357104a77ce84c3fb24e42f21b77aa562',
        'pl': '9a0bfa1349c06326cb003f9884cbdf96dd16ec6f9b18d38c04defbb161a440cb',
        'pt': '7b9dbb2b055bc58169cb4b937db535a1ea44f52df57698572c65f2dff230af8a',
        'ro': '923d6aeda0336df4a842454b115c8c1ac73286830d224009a053b4be456e19c6',
        'sk': 'cac5d3359a3ef69bc38d67f88e3e2ad47dad53c727cd72bc721e786b63dff98b',
        'sl': '832d8e57c037140d19b1803307eff4bbfd719b3ace1fcaf810f868d4b38836d5',
        'sv': 'e3068c15fbb5d636a96c2b50069c0f5fd7e195eb7168edd173d0281b76699dbe',
    },
};
