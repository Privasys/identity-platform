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
    version: 'c4f81f235935a605',
    digests: {
        'bg': '3c3250e0d6313437eab98f3f5e2502690f39d9c2e7187d6c27145015efb87010',
        'cs': '829f5af95e5aa767a94bdeaa0f2516a406da716c30bbc168aff4850e2f8b873c',
        'cy': '4cd5cc2dc845556c06168f1caf50c0e5940f47ceb5f8340f2392bf9f35478eac',
        'da': 'a462ce320f07326b1350d9faf6ba3dc53fe3dd1cb14e669fe8770f803d4fe662',
        'de': '2ef6d5e7ba1b1591b1be75b25e6dfc14358b9757f70a7f99f1e547df6bd4b99e',
        'el': 'cb7d483bb7b2f5b4f44a482d89f48ea3e4aa3e6d6ee4b4984911f8597a45cea2',
        'es': '6a92bc28151a002b09b8301b62ec025712cf877df2addbce9dd4d88a5114d0e9',
        'et': 'a16986fca740526c8fec3c46861c134de98bbc8c47b6625fd9b6205397d01505',
        'fi': '2bd5120224ecb68cb9c2aee868684b04825bfe109e21c8d729dc430c555b4efa',
        'fr': '7c8c5fbe53e05efeb96c8a70049ea3ff73e3afc17eed60749655447f654b90ba',
        'ga': '14588af41e8d337bd18146abbd1c4d277e142143c6fa9e28f0cd2fa8ff5edbb2',
        'hr': '859febd7c33cfcd3985a750cc8a33e81944c23083b291a32e1362182bff61f9f',
        'hu': 'b66cd6999a4fc5ced1ff31482b6c4fdede3561b551279525326432769fdb9e0e',
        'it': '0900df71051a4efd19daab1d47afd7cd709f216e3267e44994b19866147d03be',
        'lt': 'd167642a79fef89cbae99111b010ee46b511cd93a2be72cc7a6588a733b2fd4a',
        'lv': '60d23744edc45a675b7d4322326178c11c15a39298bbc885eb57b077c87ddf08',
        'mt': 'eb55513b96714bae6ab9ede425e5ab0a000e460a13a02cacb1a73285db57c946',
        'nl': 'c64d2bc49bfa47d98a7d55da8323d2140e19500916ae1d691180dddbe1d5fc12',
        'pl': 'a255b0b44faec0bece16a76a48f160d2568fe120334deb7ca2feffa51bad271e',
        'pt': 'c3b966aeba5c23c77354a9b1f42c6d192142f0ac08de56ce65e53a7833b40834',
        'ro': '7f1daf343aeb2e92bc4e9af0f8bfedc623f33ecd3abf1d0a17e864ac3441a9e1',
        'ru': '82974735681fc6553fda2f14650626078730c0905d4738332f0e13b79a9ee9a2',
        'sk': '50a7a4d2cb44ffaa87d5b33756c7a9510ea4f304943737ef23c0a0eb0375e648',
        'sl': 'd6d8f93ba074b3afeb8bf1fc9008c834743c83ead8c445973345b6487ff3737d',
        'sv': 'd102a16c7e9652763295fa64d4eeb2d1de60b92a1f2af61a1644db05b6cd5f88',
    },
};
