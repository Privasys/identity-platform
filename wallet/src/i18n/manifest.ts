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
    version: '91de89b6142e8c2a',
    digests: {
        'bg': '8c8f5a0c2cf4a7cb0f4344087640585b6bc2210f7cf7cf7276a029f7230cdc71',
        'cs': '97253d59832b654ac54c7f4180ae9c49600e7eddae7f8aa25e1782e560b1c434',
        'cy': '91e9db13123efd6556e0d936dc31a82ee3274bb9e24e1566552dbb4eb7d860ca',
        'da': 'd922da3f2d930a81ed70712b7c429b319bead56ca3e88623834a99668cecaf58',
        'de': '6787730f276a1e5c129ed304c9d2a67dec9685d42ba05d508139e13022ea7b28',
        'el': 'aa3c77b350f410d967cfb184e6fe7a2859a383d0d0de6208159ca173c5e6e53a',
        'es': '65181e8da350d7d773585fcf9594d85e374bcbd596c5c4b749b3314677a0c816',
        'et': '56dd7d79a403a80c50660333ab73c9320383117072920fc311f38038f2446f28',
        'fi': '03c34dfd90e88cb8b63bd3a7567c63cbb097528b8849429aadd45d74a084bc77',
        'fr': '8b823d5ac04d70f8ca08feaa49d8e182288833e55ad82b7c98a881d405755974',
        'ga': '5957cccb748fb0edc75888422b0d34d189d1a37e587f24b276d71ddd7279e414',
        'hr': '47d16e237a56d175833dc11d23486073f99ea2a6b14b2a516d27042b934f0f66',
        'hu': '78ae8b8c50877e95501da7634aca211d0d4cf1ff42306ceb295342611d1c5995',
        'it': '2d13951bf01d325a89a4f3e386ae15db5b82eebfc5b9ce676f0718917d2619b9',
        'lt': '94893e24eb7c0b3803b186095613d0c4c7c7be92bcf5c3687ad4538dc642b71b',
        'lv': '082f52e76b6a0133d8bda3c29f75c9b0ef591729aa1cb476e9502651e496957a',
        'mt': 'df3d96126d34d72e4524cb9e3a50b65bcb7e3094862e7b23ef8e65f650bf2a94',
        'nl': '26c571c3d3fad0ee0c688b16f62f4c673b105bb4a256dbae32052fb9c38c0536',
        'pl': '7ec901f3ed738c1a56a47ff04152f7e3787cf13c12972b85a4b09b427b80dbe1',
        'pt': 'd312f6f02e5aee91c80bd21a3b7787a48a7a3a8a661c719836c36284f4a65faa',
        'ro': '833fdb91123423009c666203dadab85121de40cc09b297db997b35b43fab32fb',
        'sk': 'd2a7c86960b95350baed217833cb946ee87cea090ae700ef359b8a9c128a36c3',
        'sl': 'da026c8ce10685455145d9086c3c1828d664b8207fdae68edd68ebabebde2ae3',
        'sv': 'c063b9bd4d3be32ddc5c686eefd4b018d94f11d39c3547b7db65accfcbc336f4',
    },
};
