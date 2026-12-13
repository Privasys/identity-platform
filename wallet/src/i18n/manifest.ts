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
    version: '7361f93ef4bded9c',
    digests: {
        'bg': '03f4a022ceea21fd421dd5b52254b76c73c0a662badfb551080f2a7fa1eabafb',
        'cs': '924fe48c11820258c144082db23dd39d1891ca0c55c06231513d0bf0462b228f',
        'cy': '75f385e89cd96f0142d75c58afa43650e6fea1fc03255a4338d13e34114d0637',
        'da': '82b9c6c1fec0901907c610a0d3b36dc64fd2f9b560b2e0b06010a29a2170127e',
        'de': '573ed07e3855aa0037ba56fdd67192bdb7b8b19dbfbaeb571581aabe2593d179',
        'el': '4beef9023641ed9f4fe8834bc29f4046a6e53af2ffdbbad0aee4bac67f939239',
        'es': '959d937add98f0cf66f31f4f1de8321a62bd10fc0b4712af41b916b1f342d31f',
        'et': 'e6a5e53655948b0b85e151a7df593766e58eae90bbaca751f316bd1bec0a43e5',
        'fi': '4208ad3e2f684aad90651c9bf23b6c2d8f2db597f25d854f63dd6dce414a55ec',
        'fr': 'd947787ca885e8ad3a1e6c18b3b7a1b71f00144d80b1cd66d6ba8eca49109973',
        'ga': 'f76f8bcb8a83c41b939610acb1b9ea7da7da0b93da90a9a3b92c9f9568d8b6c3',
        'hr': '1965e42992d02c51fa191b71b12881142021151772bfd14920b9ae7764372d8a',
        'hu': '8194391a374d7152a00b82b6b33368de8bbee0d36c79f73f1de92bfefe12e0c1',
        'it': '033927243e831f8ef081f3952cce5625c7e95c16a7fe7222debb1b9c9c25088d',
        'lt': 'bc45eeaca6751f1f78cbd6cf7a085de91c655b5fd28b1e067127d9acfd15c5d3',
        'lv': 'b3e23480630dfe3eaca794b9981cf4832504ffcaabefc1bb0768fcc8ea0d8dfe',
        'mt': '37c4936d211f10cf3f3b444ff52d4c4dcaf0031cef8d61c6310175d575e37a39',
        'nl': '7e561b787a72f5f67bc5b1369867202c96b50b0ba8fd454da1918bf3c52adbd7',
        'pl': 'fc998e494d21ffef7b50e6663df395886bd99d4bb2fa9a958872ca85e74b2fab',
        'pt': '5c2a830379e81b75d17aa267bf5f8f04a7676c71d1c1763cc61168d58e9ebdaa',
        'ro': '97bd4d14e2795527e5087825b4e69c553d7350eefe71fd949172f4c8fc463872',
        'sk': '0765cfaba0773316f86b2456824155ee76de7b3d51b5c640d4350e36253aeafd',
        'sl': '7715b5e6e149dd8e195457dc60bf6f383c55dc482e8e5b695e202bdff909e56a',
        'sv': '34c97b349c71dbd406d9320e9afb7801dcfd721b67204eba7acff4d7d80b80c9',
    },
};
