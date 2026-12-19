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
    version: '3482ac98ef2de76d',
    digests: {
        'bg': '26b5be9639aacdaa23c382156ea9f00dceb5b6b88bd202d0e62a3c0a1adb6297',
        'cs': '847c51e86a39545089b8ed0ac713b39a015f2db14763e6fda15cc9f1eb8b33d6',
        'cy': '3247962f8037cbab532911cb4545c3ca8e9ff378299da09fb65f1f9dfbecd1c2',
        'da': '56399b49d4f6a518e1620588759faac96e7cbf40ebbd1c74b49e68d37b5a23f5',
        'de': '32b839528281b76210a50b6c49cb77065acabd83e9bb0492d99521cee74c188a',
        'el': '3f53b67b33987adc6bc7917a0ef430540c81209c12ca5aa2044e15c3e181c903',
        'es': '2e5e0f110cb4895204c1ac3860c24262608492c1e37086be041223ed2e2c84de',
        'et': '25b2d1ef94f4f84f466495613d415a6e682519ce8cb68934f15c0be8d4aaad57',
        'fi': 'a682290940e1a8a1e6a9f2c364a0498e13c171ac152c1cfc6a5749e672dc0083',
        'fr': 'b7f63076d936fc48fb4a7b00919aa2a9dfb757692fb36b0523836ffb3ede87d1',
        'ga': '8ead25f67f4571cebb055ade0db45a09cd2156ba22a22fa8028c55125e49f748',
        'hr': '41376c811a7dd4492c82b8115c6b779aae641341e72d472b20fda7970d7e779e',
        'hu': '940ea3279a4eae6056cced97ca4bcb56fbbcd9604a9efe9f78398832933c038c',
        'it': '3bad42f3e9b91fe3437cc0d3a72662b55a75172f102d2d3a24b5929220ac5fbc',
        'lt': '7ec7827655cad21eb5320c402431a333e8cb9d110051246c3b7dbb3c30888e16',
        'lv': '0e0ea9347b98ce387306ab291be6c5fd7945dcc6ec3ee7af8646fb56fa33739c',
        'mt': '301ab3363e035d6680147f15b6fa5a92b6257cf9d943b3718f55f914d257c778',
        'nl': '5dfc07d2089e2222f904a29cf92638111c61590e6fc542d3515cd1f66d8f3a94',
        'pl': '5ef8df49b84edf474b1b2ad51de3f18a1dcd53b837c331aceea58a35a284b00c',
        'pt': '7f9f5ec70258f1f490d8ba250b2562d0ade1c45193bbdbffd8b6b106f78361ec',
        'ro': 'e664858d4986d8ea8b8b1d4ffc25c1caffd5a00aebed4f3c1f8520dd6a147d47',
        'sk': '0ffc2ad64c4a4db3cf3e429c384f3dff6948d9d592838e5095f65b464ed17971',
        'sl': 'bb5032676211bd3aa3f9b1d5a0d55e75659f4084d15b8b5a64ace0ec49bb77da',
        'sv': '292a6e58a7fece7c3429dcac4b84e32f07b1a04b9401f191512823e49fbb5c01',
    },
};
