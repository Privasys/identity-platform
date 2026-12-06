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
    version: '2b333eea260a0b0e',
    digests: {
        'bg': 'b31387e534c1d69590f4b597c847a1407a3562d5d953c7d6a3b6cdde51c9175c',
        'cs': 'd59db5e49c06ac8f99e13e4c2178e9ed9cad9dd6b7f6283e0b70ba03ed898441',
        'cy': 'b42258a0566e68c9b0233b50aca816279e020ad10565816c29f5456fc5d60ed4',
        'da': 'ace9515c2ddd98e2271dc198e5e046cea8b1e709f4d0dd46bbd1acab83f2ff1d',
        'de': 'dd2f12a28554d8fbd73a4f969bb24a5af92f6717a04c1f9e5333ed06173c2ed0',
        'el': '63b6497c2456c6b6b7358ad0ac9b40dd672186d22e5143e012f6688d73f780ad',
        'es': '6693285742c2ec93382d6af81bbee0f4649f2b9403f700051d881275537116d1',
        'et': '3611579e4c59d999fc7ac0209877d681ca653514b85098c32366f5f0ab3504aa',
        'fi': 'fef3007616dfd9b926d7723ffe789c76533973733c241408fde3d15c6d507754',
        'fr': '5617601b8b1b957cd353d590e7bc54c5de32a1a93a683418eb8823fca1745bdd',
        'ga': 'b37a9d267d039da16ae0aa2762546bc973cab1e5ad0393a92bb98b5948122bec',
        'hr': '34daa31696c8a7d559633eff763570ab1a6980b27ca1656cfbc9a66dc4af5092',
        'hu': '0c047698c2543a2623e358bd60b2f3dc3c1b683ed85ba4f70f1e8f3437767e4e',
        'it': '7bdaa6fc3c631cc5907b9c7fef0f95ea3c8c96cb64149a9cc63bce2b0fb536ff',
        'lt': 'fc2141e794250e6eeeaa9cd07f08b1efc9365fbd839de70a3392ea7a7fde4284',
        'lv': '16927ccba0e3aaffab4adfcbaf88ca30b14efef4136909cfe91fc82432e8db10',
        'mt': '2f62257e307231d28b03808f9e83817ebb7cdfc32bd825268cb4a269c863e369',
        'nl': '98d998fda1e27105b267106ce3ecb4edc339d6161be59f7132236bdb2f8f3ec6',
        'pl': 'b558005ee646c725c60e4687271a5a7b6a81436b6f0e235b3cde3bc3a76464e3',
        'pt': 'b98f2c13ee0dbde9b6beddcb21d4daf26c7635cd0a836848fe129b72d1330413',
        'ro': '34bd6ef8d532112f3f3cdacfe288e3f9d03e1aa73333338117acd07dfdef3c1c',
        'sk': 'a008ead8dce4eb9b0509bf9cf80501de0fe26bd5b78be4b158d264aeada17af5',
        'sl': 'c112454baae46d783f326bc4215df5c3080ab6392309129a6341b29777ccf485',
        'sv': '98aaea597be39b7974074bd897ba5ed4f545915e62e9d0a677cc71ab6f28f62f',
    },
};
