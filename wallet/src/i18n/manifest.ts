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
    version: '91a981a59391e2c7',
    digests: {
        'bg': '9680d4088db813256c9c247bb70b2b23ab507c1444fc538987a0d2d7ec813a0a',
        'cs': '62173c1d8e50645e20290694656a2e0bf8384f94f8c32b91b092738584dac3c6',
        'cy': 'd3463162c747f709657ddc4c55a061732225a019b761256cfc341eb3b537c7b4',
        'da': 'ce8b8ebe8d9fe1ecf7321406e5f3282b5d6f0f977bb4a70eda5f8498955961ff',
        'de': '8044508da0c35970c410f278a9330ce129da9ef81ee71f42521289a77510a7a2',
        'el': '5d552af2c6e71ab2337bbf3781bf31c8a8fd4be5f3a018dc895e52bb6007b2df',
        'es': '7881d9bbbf077701c1346bf9434db0f58c0f5e1f0f4f10fc6a6485c4148bdda6',
        'et': 'ed8e210e7a7a6779c2e4e1a94d5fdd631addbb2c8e93ce04eeb2f6b9446d0b88',
        'fi': '3eff77f4c5ef4ab282b912100f74cab4125c9dfcf10f10481dc8e52b26441b92',
        'fr': '0ec43063e430f7f0b3f49104e4004ca57735b6536489b662fd309a50012f8f70',
        'ga': '0427c113eb0a159e9825fd3bed89d8504912d12d55672d0fdb139a60d78eea10',
        'hr': '6864ac380d94b7f777a243b17489841e7e4ae97be2ace6a2c0fbbbd545bbc1b5',
        'hu': 'b9b068050a26a738b3ac6c87454cfa61ed437ae23f7e743b1aa502df2a20d52e',
        'it': '663613aa25af777c530bff41d13a5550aefcd135f72a2f2c2d15f7d50deb7fda',
        'lt': '7274178d4c0c11ceaafd4f5f792ba648f2bc777460e23f51902cb87f1a59a156',
        'lv': '531abe3331ecc8fe442828cd930419eafb85ab11260342222eefc2cbb8ab143b',
        'mt': '6faa4e4aa03096d02be3f48d7929a160642c7e3dc0e814f22c71e610707dcf26',
        'nl': '5b2104f0daa1921b0d24070f798d2fdcbed81bf5b78af2ec902e6241f61904aa',
        'pl': 'c148bbca45e17c67ab32455ecdc01dbccea52d0202b2560407585d5eecf0fef4',
        'pt': 'e62fd0ba22478859c2d6b2fbdd7758ba502f3e45d3330e2400b3d83792d8da0a',
        'ro': '0e73d3e56a0be6d3c3e61dbd8797a8299fcd55b53ff754f8d31a1a185f4c69e6',
        'sk': 'fbe35f9fc01f16634cd8062d840a423c4d38076669df818ffe47399d4badba93',
        'sl': '627941c319798d6fb4fb0fef543a9cb41f459617c28e8860a536be261e6ab7bf',
        'sv': '5e2cd35345a54fcbe58baf4f9cc87bbc53f4f8c936e66497d651c4886d3bfab6',
    },
};
