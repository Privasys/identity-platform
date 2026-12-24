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
    version: 'a05bc9217e9d5c4f',
    digests: {
        'bg': 'f3557b8e5fdda3a8ee13633654089140c9263986ba2efb60e2b15a92d7ecf9a1',
        'cs': '92d1a0b14f93f8819498524913566889a1645b4b730f8d4cb8966ab2a90595a3',
        'cy': '8c63148750fbdf014c66b305a16c3627010088b4420991c9b33239b80ab168ae',
        'da': '45f56e51b94d811b6fb109b3298b544fbd81e66a87ce408e69fd4af128faf6d6',
        'de': '8d6b288d2a91b2c934ec76d53736761b7bc27c67242c041121f8c97646454872',
        'el': 'ce4fc2ac0bc9bd840a03bbb7fcc064d42a13713e1c1d2483cae4954c0c3c2938',
        'es': '2d78b77311c26677bdc8152fc96c89d3010fae748de9b93f99c256b2d661e4d8',
        'et': 'c5b47918ff1d5a2177b93769621e68eba2225643dd33c1b150421c87d8d6d49e',
        'fi': '410b592d935f5a0d3fb9cac72ffcc7de8f7b789e3de5ba8f6ff1a189af91f570',
        'fr': 'b79558fd973900d5f7597b6c0f368e1d0248d111d3c49543015404e8e03ae82b',
        'ga': '354b016e159646404f95e4a8748b614da144fdd89059f606f87044f81ba93e1b',
        'hr': 'dadaaefe47c2a0d78b8f678394649ef964f7595fdf04c90a3e5430f4cb4ab460',
        'hu': '0910ebbe8d780e07166c5f5463e1cec7c3ba93a4dc944c5f1d98103b34bc5dcc',
        'it': 'c11358b4d7de6a85beb1989cff664a676a0517ac0a923f7769aceb147f2519f4',
        'lt': '920eccaab819e6a74b7ee858352723cb267ccc075e9685360a65e281e9275701',
        'lv': '48ab41b96a69d766b1b12bf31f314ff0fc42730b2f06805bb5b16d13c60c251d',
        'mt': 'eec55dc20fa24aebe112cd013dc45367548fd4af506c4ecc58b1e7e6901420f2',
        'nl': 'bd31636db0038fd241a208dc7c890a1040c0cdad47ee916505ac12efe31e5b3f',
        'pl': 'a010fde886fc6ae6b0590dc26b7702a0ae8fdd2725c28ac01b44017107897b9b',
        'pt': '0a8c68d7d81ea48b5eec33297dec6de3973056c9e9ba2c7894bed7bd0fc9ecee',
        'ro': '6cbb75c3a6001072d0018304e5dcdc2cc04a0b8bd7a5e08f6269dd39a2037f82',
        'ru': '7947218cf940c67fa5e5e2da7d0cbd305cc7eca20da336332d5aaa1946ddce2b',
        'sk': '88242715eff1920a7e1c5c4acdd1d9d74e945f4aec447e3f381182ec6947ad69',
        'sl': '83c20218827b71656b956bf866274637d013a8c77754da1696ca586c471842c9',
        'sv': '65f753445f663f769b217062b892ee42087c17f4af524d2ecba2a016ea58fa83',
    },
};
