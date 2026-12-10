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
    version: 'a03d1fa94a429513',
    digests: {
        'bg': '980841eeca6a12059258380a01fce7fcc23c09543f460c98a302fd8915b8b7b3',
        'cs': '03351a709375e1f7003a8f7996813bf30ababccbbdc2ca797c36973ffe43a1af',
        'cy': 'e44c8f85e448d63cff29fa4eb85ebd0920c842fca23b04a91d0f958457a54db5',
        'da': '2bcd286bc20a237da5cde87ced94873e269c94940cabd52558b7cdd154f4b73a',
        'de': 'a701234b60c4413f07d34ce84ffd9ca1d12a78c5e5d44ebbf71f98fe487041b9',
        'el': '2533e760c12c9ab197012fabc61c4df18a510b99c1bb386b7e0fbb126c45255e',
        'es': '70a000acc0448583f5af08b902697da9d4ef04e2e03fe04d0a752a8bd08d4c6f',
        'et': '7dbc0bcf1d7381a93250d423fc5df013ac36cb74a9c0c134bd4ef5eb70e3da77',
        'fi': 'e55fe3dfd9146a687a934389e97cba74deb1f392bac5acf6284c1e405c953e5b',
        'fr': '0a9793baad55a9c7fc096b51998ec56efe69daeb7f15e636c22bd8ef001f0fee',
        'ga': '949f7c62240b99781b8210847913702a901ec5a9f527bc98374f6df7afd91266',
        'hr': '2637b973995ad293acaa902b009cf07a3912340750d3fa76cc63db869a027ac0',
        'hu': '98390a5f12f6fcc691213f99bb17d13e12a24d772594ec2e56877649258a1a07',
        'it': '3279ecfe9221c690582afea91d943d47e48f992573b8cd02f20ac6f637ca27aa',
        'lt': '6e172cb1d1eaa61f153172d23974b591a0db9bc078e923c0ef4288153c3eda9e',
        'lv': 'd0f058790099e94319566ef24f16a4b353b8ecd444230837f7f92d5ebe1d76f4',
        'mt': 'd22eeaa7ec89754f5f697b4849fe5e931b906aead25893e697b195e1dc30c980',
        'nl': '0686dff6db794c6b92496abb73a633f1d13826b6729b6e911f9ba9b4f3f4bfef',
        'pl': '99d9e6dfa1587b047c2012679e07c88b34b4c037ab24a221bd80033060fc5e3f',
        'pt': 'f89c1fd0a507279cdaa3476f151b4fcc26799c67eb1f5c9445502155f35b0001',
        'ro': '3a16edc8289aff2453d1f537050adab102819bc71391a793caf50a1fd4b1fa4e',
        'sk': 'b1a4bb6fe341e16f61d0fe6d075c6e794a347366152bb6d634cf8e48b3a00e5e',
        'sl': '37efee68ee79a993b82d4a38988539d29815176a023822718948bfee6c48c0b5',
        'sv': 'b05d8458e52b673a16d11439ccada66ff5968f33315a0c5a5584953c30a28890',
    },
};
