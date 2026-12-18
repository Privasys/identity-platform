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
    version: '59c4b3d3885a1485',
    digests: {
        'bg': '12dc39dd586dcb1216e18a82bf2259f19fba9cfc8367b740785bc4d5bf40bb97',
        'cs': 'eb4fe9fa94441cbd11d579065c7fefb5e7c84aca55ebee796c5ccb9fab285350',
        'cy': '2c412168e6e9ad2f11ba5a2210458e1735a3b2857f9301937c078a1609413799',
        'da': '10372f09934eb603a01d9a909d87bbec9aca76d507c070731407ab7fc00dc079',
        'de': '3a943e5b64b2e793ec8167f9f9183612449165bd6070dde049ae984aeb683e7e',
        'el': '5ba8615f177acc2edf090d4d9b503605530a2e4a6592b7ea00d94bcd07f046af',
        'es': 'eee7bad96fbad02c5b14f3bed1a02082005074792f799c197380a08b47049ba3',
        'et': 'd582c1b70b1ce3c7feffe267cd3943da8c959623f3b55a3b1eacfcc62f0f36dc',
        'fi': 'd403d4ed1040e0a6957aacc111870380db21b2d0839c7779c7f412fad9adf6dd',
        'fr': 'f9e2cb16d55abf7fd9feac0a34348826922f918f3d7373d66e153d8a8da2b65b',
        'ga': '6bfc76390cbc2ffc90473ea07ab3b8d5b7c7005ac2e46ade692e9d9fefd5a3b2',
        'hr': 'b1d5d5ce5e8ffaa538be59e264062490d0d6dcf24da967399561b3a2aebbfb00',
        'hu': '00c0683782508498bb917c4ea086af9963239149ba3473c08a98cc5a8af35680',
        'it': '6f48a2d6d0562b749069a78a0dd6dde231ceca0afc1319c1ba0cbf4ab2be5ecc',
        'lt': 'f5f8787be95f72664fd0bb12dc34fd60542eb95dc6fd5852cccf96dee5454a5f',
        'lv': 'be836f7a14cf6bfd877ab277aab1112e36bcb60367d3790f1015524499da4485',
        'mt': '0b793349fcc0817852e49d136817a0cfce10080f4e686559050475c2110e1a44',
        'nl': '2e5205c78f878d63c694ee4b01e31356f32c6c12bf92af8d638a1d3105dfdd87',
        'pl': '86a99dc7611189a79aa12792e19f28c558ae89c2c1d065bdc7bfee74076512dd',
        'pt': 'be0f0d4b63eda0ccd3bfea33087112ef8b1568c9f0eb999de787ea8fd86dfa29',
        'ro': 'f8d1845e5614c7166c893737f8c81f8fc5dff2a577c0c8df66101c17949cb3a3',
        'sk': '05b3806846a487e818102686a2a100662375220acbcbd937af2f4c8703ad9727',
        'sl': '795093c4a06c063f362c1b82f250aa7d78857dc9d0f74ea1db8be18d3a1de213',
        'sv': '0e142647e4b939dd909831af27398d2f035b481ae908b73807669b60d4838d5f',
    },
};
