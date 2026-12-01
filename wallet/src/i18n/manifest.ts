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
    version: '938aa6dea7a69f43',
    digests: {
        'bg': '74177e65715a0fa768f2054af0852f2e0896d594d204aaa37c9bcf2b0c18a576',
        'cs': 'b14287434a28d865b195ab2823bfa6c1457b04c9bbc75a7662c960d192ef61b4',
        'cy': 'bd76ebaf14074b997b5ad66eb8498c834760be700050e0e938fb51b5d1af5cdd',
        'da': '6ae31cb55fed2f3ae1262ddc25ebeef7684eca80da28a6839da1401475de4961',
        'de': 'de0ec33a3dee97efec835b7ba5620253c08cecfcef32ef979f2b169a1c99c84f',
        'el': '4187108609a3f3abd4c269352bc77c0f4da805fa83d93dee0908fc196b40fbc9',
        'es': '55cfa723149bd5b3e80c6b6ea68ed71e1e8b85e194aa6a205088ccbd0a9fb2c4',
        'et': '36779aaeae9984f564d7ec6d64393d5d47725e947654afeeee03f8cf936339ac',
        'fi': 'dcc94e328a5bb8f83e4f93c78ffc834918e660f1e154a34787bf491a79d91b31',
        'fr': 'af59decca0dd972dedf2b36c1e4f0a8d1d1ea16cf0b0e5d7c691e136918405b1',
        'ga': 'a3c9a1e091056f8663323ce6751f351c94b2e87cf6c32e5a00f0a081604613a1',
        'hr': '2d9e17eb53cebc0cb67c600d91f6fcef1fe40dcb249c537d541358d03db79f3f',
        'hu': '9a82ba3ef6845c42bad20df6c9e9476dabc8d1216bb8a8207bf3fe4e9c4a10d3',
        'it': 'c3875b2a2b53160a5fc502f7469033d788534b0ccfc1e0b671c1b78d8027867b',
        'lt': '3d7c0978a8c8f53e43c95ef77f11249b79760c0fb60cac62c870d4e3c3681cd9',
        'lv': '0545b4d246a6a9813c6e6d179fd315a5751b4ab5f1bba750087046533f0059c9',
        'mt': 'f59ebad8a8bdf8ec9490124a8ea082e978bd8d84351a1f911988b8a8792d180d',
        'nl': '8b2bc60b213e01f2031847aad2aefdba84ddb32bf2142c0f8c2da17a835d7237',
        'pl': '9874266af8e395eecde60aaab18189c7da2204162efb43f92cb7d6c50f3feb6c',
        'pt': '24132794584be00bb707f62d4a0af0544bfc37f2827c2f7f0034e05885d81a8d',
        'ro': '3fc7771df068409ae74a6e9937fe4a52bd331ad577a0714e40bd921b041adcf4',
        'sk': 'd3ccaf8558ee83076943b8dc2bb3bbd39950747633661024b39425b8f9e11abc',
        'sl': '596e7ccd99be9b69121ee87cbbd5cf99a1ed2ff9882bdf79b480a3ba7a8cbe2d',
        'sv': '0c6b06266ecd39958bc4682f3562537b14d2b9d65c98f96dfad498ddda28ee78',
    },
};
