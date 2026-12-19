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
    version: 'd7c9df4b9b41d638',
    digests: {
        'bg': '04c7aa7041d272a456b267635bb70288168f82733dc4f9d102fd6ec76c10d345',
        'cs': '08c055a2d7aec4e3f578891d11c312a6e4ef6da70fba1371d4007e48d2d2467a',
        'cy': '4cd5cc2dc845556c06168f1caf50c0e5940f47ceb5f8340f2392bf9f35478eac',
        'da': '8878cc9ae1e5d9739f12d06a4dfb28eb4e3689116d04e50cdbacf1299d7176fa',
        'de': 'bb5d4d2aac6545a6951845aebe0bade7ad0bce58c624123a2486b2190e6c2e59',
        'el': '07e04b79e06a64fd1eb5e79179630e190854df704a71700371cf73bc0a932ff2',
        'es': '6a92bc28151a002b09b8301b62ec025712cf877df2addbce9dd4d88a5114d0e9',
        'et': 'a16986fca740526c8fec3c46861c134de98bbc8c47b6625fd9b6205397d01505',
        'fi': '2bd5120224ecb68cb9c2aee868684b04825bfe109e21c8d729dc430c555b4efa',
        'fr': '7c8c5fbe53e05efeb96c8a70049ea3ff73e3afc17eed60749655447f654b90ba',
        'ga': '8ea077dc94d67d24463408aee64ba0d2e29a578abc57f5acb0e1159efc92155a',
        'hr': 'c235422fda3b7bfd08747c7a5f07a9a526f8e4b57d47917cc0b56b5f42a13fbd',
        'hu': 'b66cd6999a4fc5ced1ff31482b6c4fdede3561b551279525326432769fdb9e0e',
        'it': '2689d3f291f0d48075d7d20439b653dc26edb15e08555ec2c22981e0c2bea309',
        'lt': '1baac3703b0f9b012116842bcbc78de36a8c9cf7fc5f8d584ee2d51066942ae5',
        'lv': 'dddb05270b40d890d0140d7052d697f2a8b1820e643344d9afd3e09fcfeed4db',
        'mt': '25eb325f88bf1ad3e5c5dd643b9a410c7874cb2741d695aaa52dfa739e9ad642',
        'nl': 'c64d2bc49bfa47d98a7d55da8323d2140e19500916ae1d691180dddbe1d5fc12',
        'pl': 'a1fc0c1b8c0c96d338de5b3633689f34516bc56129620c90a54187a764c283a3',
        'pt': 'a148ca67175a104348775f047b11d5eed472cef5c646d2000dbd1cd9bbf8ec12',
        'ro': '1f18435a9069cbeb48f1e4c1aa67a98356be2388bf3a2a5a1b5f202884e435a8',
        'ru': 'b53eadc3d9519843b7e65e1d36412419980d8881b21a0eda3526047b95c16885',
        'sk': '2a0833ddeaebc37a90e658cbc0e96c8a0041d3d404c20f4a971537463f61aa19',
        'sl': 'be0149c4cb7e62811ffe0b019dba72c04382f7844ed3e76f2bb12223ab7e84dd',
        'sv': 'ca9e4a9019f08c4fa4469396972e85de329d6f9a10f27f822586a78e7665621e',
    },
};
