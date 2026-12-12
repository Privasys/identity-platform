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
    version: 'b14bd7de431170a5',
    digests: {
        'bg': 'c507548d154b857fc41d5fc8fb3058af545bb9a4ec8a2160b1dd03dbabaf311a',
        'cs': '10568f88f4f58f9b1b5cb1c6397cdec48473f25f3991e77e48f09df38f5db0d1',
        'cy': '029c0c581304d076d45e310754f40fef8c9c434e9cbc4dfdd1abb16ea20b5e49',
        'da': '5f561e80f1a0f6aaf64921c55b5e56d1b70bd8ef77b8a2a85b5b602d62bb1787',
        'de': 'b9ad191a87dccb0d1a79d180708f881bb1d8fe6f4d0a43efcde218efc03778ea',
        'el': 'f8226511b6447e4339424c7c838904035005b4638ab274cd55c606563a211d58',
        'es': '857d5c0f31bab104fe40c07bdf171758d7facc2a4652365e9702a7d447c9c233',
        'et': '31785a461f272dc51e37c4114899596356e3ae967b723e26b3a4a26fc3937614',
        'fi': 'ff106b542f9d2acb9b6c21d38845876ae2dbeb3e15aab9013653fbc7333cfed6',
        'fr': '1602f0f5c7f1a65f1b431a788a876bbbf56a32e4c6a11b6a4189047932dca809',
        'ga': 'bdf8d587983243fa1c400f1401e27403904f6c5b86bf17c37b04e1771cdbd121',
        'hr': '4162450d75590fcf41b1f17d3e3a6747c708fe6c0fa6bdc8fa97549355b10fbd',
        'hu': 'cfad806420c61609b6e2a2179880bd66803e3cb1eca48a39d45ff15df7c6a2d1',
        'it': 'b312e9298a6652eaea3fa255648535dfe734c32a3aaba1e519e7f4bc70aa67fb',
        'lt': '7ebc7513ba4267cbcee1ca5ce97119512ad99dd98daf16319f52c1cdb3ff6090',
        'lv': 'c83d2744f8f2720525cee086ab5255d2113a2fb3877118e30690e3fa16f738d7',
        'mt': '9abb9c2506bccae329780826881a999975d363d4ef3ebf87664ee100c8fa1cfd',
        'nl': '085a8b2941d5a20c0602eef9583a31150956c07fc86abb2d99d9d7a946fcea63',
        'pl': '4c073cfdd7021408841482f2a268b862e22d5a2bd3be441c99467226b58bd141',
        'pt': '2f3214b1a0954b36be26863754f748f4a2fa8b539ab3d4c434e3cba4d08f4403',
        'ro': 'a128446d84b5545c42dc9ea335f0493ec98a408eed738ba0f69b30fb662aa5d4',
        'sk': '23dc78d968d981244e87f0b0fd1b68703970ed4e7c7c28153fe2911b834e34c2',
        'sl': '43a70f097e1d30a2290801dd4c01cbb23900925d4a40cf968d8f251ba86daadb',
        'sv': 'c57bb6f5725d524c61dcfafd80e9f8d5fed1fbad666452a7131df29ff7d0aa3a',
    },
};
