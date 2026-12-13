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
    version: 'eba859ab65cd21a6',
    digests: {
        'bg': '69d64b3deb7c819c722bb14e470904baf362f3914aa1e244243134efed4876b6',
        'cs': '88cd72cf215c86ec6644d5486e950f9fd13bb899741e3b2a97f5a81bb190c236',
        'cy': 'dcec7d09e71e9a1660ea53f9fe2db950d8da4918be17b7d031475d894df81bec',
        'da': '4389ecf972d89f603055c1733c9b30bdb15be153689e7f7c62462135e5f52ad8',
        'de': '94a08aa6d0627e839431921f6417a59facdcd82c46f2d0e17916decdd14086d4',
        'el': 'ddf75e4521992c9695ba1499218c49695e57206fb1ad47d4af901a1691a86a88',
        'es': '1320adebbbf9e19b038d66416fb6a5223d8283a2809bf3537ecf23d87994fb86',
        'et': '49abcb0991f1682717e70271b3466200d8f088551488ccd02e2cba9b2f2a0efd',
        'fi': 'eb3981b27614954bc0f6939bdd0493e34e4ed89c40a6365ae6b7f10eae0b4b59',
        'fr': '19eecd36cd873bee1792800a718907bfe16f4de91f8d32cbbba695d63c386a33',
        'ga': 'acb5844efd1df33f25f17eb4e613c6ead93d7b0d9682e45f6c08738c6cdc2d3e',
        'hr': '62ca922a6fc8e30a4e7fce9f27c79b491d676ab62fabb0fa27672cc88199b9b9',
        'hu': '164fbfd12316325cf539df99372957ede9a1415afaf604f62b3eca9d6d6ee944',
        'it': 'e78ff137d5e2e2d06ff7e315b9022ccad29bf92fb88a452960d8bf0f4d79aaa4',
        'lt': 'bddb630d9db7efd6a03296846cf225550f07b7c36cce55d373b35128f9d4fcb2',
        'lv': 'd0efb08e309717615d7d8ab097a40953709e36dbae6ad2b2e846361662691fec',
        'mt': 'bfcd2a44de6bcdf39d75eaf33ed9ca45fd712135b9385bda3790995f6cc46c73',
        'nl': 'fc77fd1a9f6c05df0b15eb10662c3e0e55f41631e1a50dc9d369c43130a0b183',
        'pl': '948dbd79be9379c749aed42134112b61d3f94193966ce6f6bfb9aa351e0ee4c3',
        'pt': '01b7c841920a5198fb7a8b05573413a226bea4f4db0f2c5eaba5aa3052893918',
        'ro': '3c6fdf361d010591ccfad7d53d4b1f17d86aceef233ef54d6c98b97687f817f7',
        'sk': '918f32497c51bb8f11ce5f21cb4b588382080f794554bb4b6c6a46ea4586a410',
        'sl': '71201a14d62d1b5e2b39494dadd8c624fe85afbb7141d611c9e0bdce09032349',
        'sv': '6434f3de6841288cd5888be9141df9ede0e09edd0fe5a1637e8cc0727c796b27',
    },
};
