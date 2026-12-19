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
    version: '47948d4e86968ffe',
    digests: {
        'bg': '744c939fe822b61b59ef572c45608a4a8ca9f15f76ff909edbca4dcdf6efd99a',
        'cs': '78936f6896b058b27b09b19680be01c0966a21725af685ad8eaa096402ad0db7',
        'cy': 'cee5083c54fac2f1cd97867c33a4f51249c3d62ae1d186c3ff8377863c7fb747',
        'da': '54fc8af447b79d92f197cc24618b3fe7069748b9ca09dd91ffe8f919633c34a4',
        'de': 'b7e58a5de64abe2dee0785c282bd5b7bb18e8bb5aa76d42c9e52265e48370a0a',
        'el': 'd82814ce8d51305461eeebefd4b71b8e4ba3a6be3996a5b5d91e4b489d453213',
        'es': '89b73347c5ee49179aecaf7ef96bfc3ae3b8f6b8ff3fb784312541e69c5948c1',
        'et': 'ca61aabe9f479e7bff034e5ddae274c44c24206f9413c5ece6e881818e06a340',
        'fi': 'f876acf12b22d7218f9e7c3ef4912c9a4b91d56b32b27c14055d97d9e25b9013',
        'fr': '28fe70ce97b04443386fbfe608d7773d8e90b787a4239cc13658a7055f291a18',
        'ga': 'a7d538b1dca1f43fec97b5b886b9239fde44e2a5b81937bcac4e63864f90efee',
        'hr': '939fa19129bf2ebca020b5b95d0ebc1e77a62dcf1e5c761781d6ca59f49f24a7',
        'hu': '79dacfddfef13d6765e16115c829b0d704dba43a0881896da6acdaf76b2c17e6',
        'it': 'e93486f266d90858a17591a979e98b33aafef8d2d7d5721a386610ce37140dac',
        'lt': '94d22eb0ba9c5ee79c323175c8d9cea58ff6c5570858335a5292e4150c925c90',
        'lv': '71fe5f8a531fb1323db8856ec0dd5e3561ab35a9e8cf459cedd79809a28c4bd0',
        'mt': '0ff1f7431f0cce1f4fd59afb9e49540335bd096bb96f6f930642028c4af1cb2d',
        'nl': '09ff017b7cab8705d7202844eecd941e43fcc12d65fd16d5843234c245e3ac26',
        'pl': '5452d7eec6fd17640a24d8db593dd41f2cc447d16b99d2c893dce4c05d5fef4f',
        'pt': '883dbefbcab179d673788a5b3d7258e158fdace7b8f34a7c8943388f1d34ec9d',
        'ro': '64d68d9d58451c28f86843e9423b3c843d72e4b3e4cda7990c3450de551e078f',
        'ru': 'eba39afb7cecee91ff19d2ed667d2da1bbca25030434582002fcfe9b7334a865',
        'sk': '5d66b85fbe732e5df9f4c5a25724a7e3cc1065ac7f43d228f23edb07c52e355b',
        'sl': '8462b53ca43fe25928dbb419fba08f7fcb553013a0aebd10303198dad36f179f',
        'sv': '5816f91cc4c6de7a4768781e2c46d6f93bd195c908e14dac1c9d5347b31081d4',
    },
};
