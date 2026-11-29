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
    version: '1c012037e92cb2a3',
    digests: {
        'bg': '9ab23c7e0ea0f28043358be97ece0f2330598b507eb223127ea682a313b9f65b',
        'cs': 'fa41b0b8c32224c83c46607971d6ce12ac0a5ab6edafa9699925cca292b4263c',
        'cy': '8e02fffdce3ff644fd06ab13e3e8589cbc142a266186565b7b61d273bd2e9d05',
        'da': 'f22cff251d7d4497d3265b13d53f94b074827077fab15a6d60882bdc1702227e',
        'de': '4fcd93e52c09291e6848679b2a0051fa4fd8d021ef10ed2dedc250fc1da9b26f',
        'el': '78e3db793fb459917af0d48104820bb791f8cc6ed715123b5c1a1096d37e6eac',
        'es': 'c40f40aa7e09221f68e462f28e164667811a01da0792876382f8298f7e29e618',
        'et': 'c77137dd2ca8dfb5e5a291a951f553005f736413ff2a20daacc5022a1f71f514',
        'fi': '65e06cf97523cf71ee87c4f3ab7a056683a854018c74dd6f5114084bdf235d88',
        'fr': '2ab8f3e12f48035d6463a5a18df7809e62e078ec2213aadd47183900c3b99e59',
        'ga': 'e12578271f9c421e93315fd0bd58c253a8294ee1f229c9f99e4e20605da6d24f',
        'hr': '97a2dc0f992c81c1fdb22e2ff7896f236c79864146baf563ff7cb092eb96b63a',
        'hu': '79661ed714d77c309334a71cd7340f78c9554b78dd2cb34c0c8bf6e6de9d37d1',
        'it': '7143bfdeecd9300aaf1cb6902f3713e005afeb799f215e242ba6241708e21bfc',
        'lt': 'd8c2e76ce1ff9665a64332903f925771d9a5d81710c8d1370a30dc45d87b96ea',
        'lv': 'b6e2331424832fbeb1e8cd5f6b1edc38a2336cfc9225c015ab98e8a603037be9',
        'mt': '1707048ce586735fb71fadd4ca0c184d2709f1c5ccc5c74c70584b9f4fd971f8',
        'nl': 'dec9b82bde52a9172cea6443dcb34017dc0cc3655b0d806c06f37903809fe67e',
        'pl': 'cfd629fc88005a6bdc15e49520062f2aa800f96abf3f2bf24787ece47f97b685',
        'pt': '5500f3e660b4a7e7ed5040e5b24b8774e315fcf7a0d65df39fe68131564a5879',
        'ro': 'f7ef793c74a96d1e82211e621c46de013abd3f3b39c5d8868b5790ac1c2d9b00',
        'sk': 'f3fef5d696953d4c05db999e3c3d17b35e5bd545fb6e4116a999470165552aee',
        'sl': '99542fc8d58a417b76aaf0386eb56f5f1d99e4c624800cb828855f17238ca926',
        'sv': 'f73e9ec1295809eefe6f5bff066f6d748360644c713a6d80aeac3a95d13d4b68',
    },
};
