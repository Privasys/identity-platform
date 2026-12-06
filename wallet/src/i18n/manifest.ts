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
    version: '641b51d9cb973e16',
    digests: {
        'bg': '7e44285fb53e0f47b4715a57018088e7a9a4f7b708ae513c25734904a63534fc',
        'cs': '3731c984f9fd033d3bfd2f74637af5cd601e2288728e7a499a1718d502963a7d',
        'cy': '22d88935ce50eb65e5a8a4a57cf8c743debec33dc0d3ef6adaf3ee6b71c998f5',
        'da': 'a61d4a3ca2a62d9bef6fbc03ebba25b8ae3849af7897a83abf9f34fcff47679a',
        'de': '5ec4c30f4c82bb5a7e5bffa734830f37f2e0c385b8ca4e1d0294e86a06da96e4',
        'el': '29a6b5742cd5fbb5a332d474e5e55994dffcf6509bb431cb00b1f0e5a68a9128',
        'es': 'e5a6859566821c149a6df171d617d6d0ed53dc9159836301552f99a86301a5f6',
        'et': '5829217ebed545fc90be218b000a4fe6d6e92fc41aac3e62ee59b747956da9d8',
        'fi': 'f5e7e8ab7d760880505780b693fc4dcb5550762d738510d16e30b996c04d231d',
        'fr': '60ef8ecb3d7df17c3cd3abc3151b3672e12dbeeb2fed4d3d0be60c3705104381',
        'ga': '5a51c8349f3eefd441cdf61a0cbbf88d9828e593e712e36c20b204e5f05de59d',
        'hr': '02d9894b2ddd058054cf3c0a436ee694e9207d046e32a3b86b88f96514c2b4f1',
        'hu': '2c5945c1c7c350a78f7ec7e91907021fdc8551964d376f02b40cf3aad53aaef3',
        'it': '6334744369f0abc447a6a9c14ca27b249c67f3d9e52ebff76b4b5097b26e1d80',
        'lt': 'df2f8d4651de2d07bcfbb16ed166e777ff7611bb1b3853dc49dfd317d1c1f8b6',
        'lv': '6249cdaaad7aa215f2d3d6d7419832430c72b20d53dd2eb9a9d077637f87eb4b',
        'mt': '3621c3b902badf1892a628032af0041765fb4461fc1c7de7709b496f7eae6ef9',
        'nl': '6343f792b7cb8c4d00700a00ecda2bd5c512d8513b5a6832d5c4e63ec509249e',
        'pl': 'd5ee862e2e23f48aa62b7654f05a041f6cf1180b7b2ee1187ec545f9e3c35f5f',
        'pt': '71ec98faef3fce362afbd39ed5107dda0d7c4010e5985e799d5cdb317b411f7c',
        'ro': 'db2539ad3af2c6bebe392a33bfb633b325fe5b7fd4079e1fbda87d2cba482c38',
        'sk': '798fa8846f004ec48a2820798c42d2db08a63a8f620d0f4e6e67113cdb01815c',
        'sl': '4ac69273d65b1249e123ef1b31c8bfc8c852399e912f10608983ad4480fec981',
        'sv': '0344e233c4f5e67ed55ad74d7acbe47e8b7971d16e1722f4877a175b219a1deb',
    },
};
