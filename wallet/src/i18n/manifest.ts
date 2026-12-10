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
    version: '3cb5e1d635a52f8a',
    digests: {
        'bg': 'edb655e003282f895cc8b1feb8b132a4a79726d11bae0de11bd43cb3e91f306e',
        'cs': '20ec3b58404c8674396eddf25a7b78c7edcea660526eb614bde3f8ff74baf95b',
        'cy': 'b70744d7a4e663b100af4c09d1f1a74fbf5641b552244aaddd75d1e05ddb8718',
        'da': 'f05c921489dd1e0ed3782f32bd5b99a3ced05ff10b8a3fed235b8848887baa42',
        'de': '5d263fba2e71257304c703ba9fafb7fd7b59668291dd4d77af766b5336df7144',
        'el': 'ee535c6bd145f34071988b92f40f0035e831ecc000bfd92280a97316eea05762',
        'es': 'd4cb5168e77ce6bbcbab91e75e9c8220d9f8d127ed593f0c65c702e13e1dc480',
        'et': 'bdaa8913427efc3f952c96ba626fffd0023739c4414a994a6be4e40bda377444',
        'fi': 'cbcd5203b203bdf06d6a0f1aeea856a6ab72cf59240f23d79181faf4c88cbe7e',
        'fr': '8c97ad1e4ad00eb7cc999358e26fae630693dee9cb774960e3762a479884b0d4',
        'ga': '738bf2d79d0af4a62ffc83664148bb9a26a4368d83653a6827bee5f95dfd92aa',
        'hr': '714345979d94d41edeb19abf637f0e5ec2b4954a5806e75779e5b7473b138d88',
        'hu': 'b072a1121ad55a876936a310d982dadd319d78c06f54891bb3036621ac097e35',
        'it': '3de45a9d977d35042a6c4026c86516cfde364b5181a19afce06e5eca194c9415',
        'lt': '1c9219e6b6c72603bea7694b8417002945556edc3b655e9800917d144c9433a2',
        'lv': 'c7b5b57cfd7b92243484d0d24260aefc0b49349e14268ba6da4f81c0a3194d17',
        'mt': '69e03a1f9ed5a6c9cb4274c895a727785b7ffbb079d9f66af3bb4efea0d60d8a',
        'nl': '2c4654227bf4143b735a0a386f36bd9ca0fd54f6b94fc9c12a4320890824e5d3',
        'pl': '7d4c0dc01fcc82f4b3cccc484ed8cf990ff4a228b806546916887052b9926505',
        'pt': 'b8a549120fd2a9554f1d104de7b38126548a8d15bfba9d094ee9b912d78510ca',
        'ro': '838e394d00a8218bc336d8b36227069894887daa8bc1075daf249f77cbdce794',
        'sk': 'cf9525c3226b59db9c1612c3357b02bc1f8a811bc78c86985225d070ffce14ff',
        'sl': '13efe6a519aa9b9da23895ad80e725c5cd8432ff52ad8b82e7da5f42940a7ba4',
        'sv': '266f381ffe8ac447bd2a6deab85ba581f3bab593191e537eaa1ef1506c819c64',
    },
};
