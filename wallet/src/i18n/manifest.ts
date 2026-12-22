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
    version: '5f68dba2c2a0b4df',
    digests: {
        'bg': 'ad72b13472cd7cd614a53ab3d17df79a6145b45c4e5c2213d58ac66eac205a3e',
        'cs': '2ce9580492589c6e317f93529039e68f5a6e4f46f59537217df90ca8e36d684c',
        'cy': '668b8d6ed117dfd684c7cc95e26ff97fd2ec1294de99890bd95b7615f0f62150',
        'da': '5e6402eae11108d0e293e86d0c46f9ff6bd85112396c25aa6ce8792e74f8136e',
        'de': '758585df543c4fa54c748c388c12eb3c70459c82867ce60ae20beada27f9a9e2',
        'el': 'c4bfa76489db2fbf2f2cf82b5ee8692f73445fedf4a50accc79319dce6a9549f',
        'es': 'c4ebf1963a60687ec0dfddb1ef0ed1a13fd3b11dfb36c16779608eb7d8dd37be',
        'et': 'aad889cb2b31a979a6d2db578d9172d63c3db39eb3ba75d525c9c0a6688f59e9',
        'fi': 'e0c8f8b819bace67beb544e06b80ea9400c8c9aef41777acf6bbbb1ce465a9cc',
        'fr': 'da111afbdeb309b2ec5c01f537945d51d841f507a7ed919d9693917dff5a0931',
        'ga': '924b35c7b8326f69556c3aa7abd6468ca5a157bb77c4eaa1a32bef623ec65cb8',
        'hr': '6798548a91c55aaf2cc1e85b33b2a43c6f429615c9ac7f920590b0de847a7528',
        'hu': '759113227bdbaa53bbff3fcfe9e5a4a79d3474199ec12b9372b09243dfdec8af',
        'it': '551cd3ada0ed19db5a822100b8766f51e330ea39ea77ab331e1f7fdc818e1198',
        'lt': '31e77a710daa54909b5f5dc4a6845f0cf6523c280d0b8c5c232525ccf50dbd19',
        'lv': '9b8d33ad725fc76733c159d0e87f01b3e2592795eb562fd3c446fa4d34c30683',
        'mt': '91494e3e5ba6d3542d8a1d72d8690b2115c41fcb456e108d7997683b70406b10',
        'nl': '65cb6cec59810a57a23e996134eb7afd678a686beb3bcc21c110bf69fd50ec2c',
        'pl': 'cb9225b42b4270ac019929dfd5f8c28d1445012fb8f4dab9e5580244ed949473',
        'pt': '931c6ce0358a45331ed887f56e8eb4f3e7a744d97b6e184c58695429efbb6b98',
        'ro': '2f75e13480b2880f374b9e144a91c3ab61b0b7423776740aa27c941238ca8df6',
        'ru': 'bef68ec014499c0e67dee12be702877067dcb191fa6ce45d26c9d9bf161960c2',
        'sk': '95b7568006dd503941d5641f96bb1c968ed6c4e66b909e5e621312c29eeee6f0',
        'sl': '2e3f3a616bd601678a84f96679807b60567eea28ff99fbf1980b4442400e9656',
        'sv': '2355bd63624b35cb4face7ab60eaf8af05cc5ae7d400b41a37e04313b4648467',
    },
};
