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
    version: '6fbad13369b24ce2',
    digests: {
        'bg': '705ed571dc2931ee5d8ca0ea4103668df0e8a33e059ba964d2d25918e6f73763',
        'cs': 'db4f6ed7d3f8b0c94176f5efdcea3c7b45c82bf3ea2724eb4315a5872dbce8e1',
        'cy': '385857fa5376003625fc13970da5c10771f34f50410d44c67b2dfb0f7c883430',
        'da': 'c4e29ac33d9098923768ac6246ee997696fbb8a8cf693906d3250ff98cdde8ff',
        'de': '3e43740f0a5637cded56afba8d329c222408af7fb2029932053509d80cbaa18a',
        'el': 'eb2d340d847dc19196a9ec77616848d4dc413284af8ffd8a90c1b7e1fd9df3a9',
        'es': '719a71735d15446b6dfa248ae03352273124c4dca978ff42e6d16a435cd51901',
        'et': '4438bbb2775cd4963fc58587cfbeb999a1c129cdeb68fadb7bbbd178467785e2',
        'fi': '8a8fa19db44a4172e70b4ae0fb9002dbf3d90ddacf2312a4077ab2b521b54f2e',
        'fr': '560a43a99037daec0a61a881bed67d0b2da0f7561f7ffb38ac5f10447ae72a12',
        'ga': '6b6e42c3785e839a42fa5a671934b3d842cb381e51f7747ebdb74b8aa4099d5b',
        'hr': 'ca8defe0a41ff6969c1d0c63c98d75ec6a16518e60af9e45cb96b7893df214ef',
        'hu': 'ece7f0260fc96d48c8c2de76a8fc606d69772250d7a8fe84d8cd97cb82bd774e',
        'it': 'a993b1144127f3af523249cb0cd958a863c9b189c5c30ff425e731a07bb3a833',
        'lt': '8fdc55d939947e8a0d90cc64961122827adfb10f1e5626294621c27f5e4115e0',
        'lv': '14c6f9b1ac979c2f5e585700af4811375bd0723e2a76d8b64aa4d7619ab4be5c',
        'mt': 'cc0cc306bc2b11953b1bf45c726875b3bf947ca9d4ed9bdb50c72af733c91d84',
        'nl': '6a4bea9261f3b5120774c370a33b81c889559c5927c30452d3b0dd3bc791b92e',
        'pl': '5e91185feb56554fde5f755bbe7521c18e478338cb7790e46a6c9265c5814efd',
        'pt': '1cf5ff025c463c6ce18293fc24205595add8058c01c908024ec41863546d8c34',
        'ro': '41de74ef2257caf09de367cfc263ea889d268866f53b2ce548f490ef549666dd',
        'sk': '7f17d0a6a306504f6828b5ccd27f0fa2a5db0a5c08045587e0cb55a7eeb2a00b',
        'sl': '3949584a46e3a42dcb7b71fa26ca00d76b50fe3591574baf5a9a5e67bdd7c6d0',
        'sv': '642c132f35d8b042b100c10cb3ba72560e674f582286f977b443f85d2fa18fdd',
    },
};
