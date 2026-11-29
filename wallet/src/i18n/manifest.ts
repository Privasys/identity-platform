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
    version: '0f939299270fd95f',
    digests: {
        'bg': 'e1f99ab61a114e6d3122504b04b93b0386b4e073088cdc7816b300da71e17cce',
        'cs': '0c53b971b30c0163fc0e4df55f715ceb0219055f2c6e6cb77c90cb8b4b9451a8',
        'cy': 'cc7ffc00e160e12e925865df1c857520f38990730ad21d98ca082ed3d8bcc49b',
        'da': '34568e052867ccb741f9b7ff488090a6ef55ceec0345865b5f118b064f2cec52',
        'de': '99d863f22dff7f0ff93e80dfaa78f0e469e25835212579b47071b307d5cbe6f7',
        'el': '95f3a3bb6b683effa6b4f186ce19152b399561cc39ed026a930c41a053bd1724',
        'es': 'a5667c542adb012d8815a8d3347283c102c6c6ffa214a1650e56a663aa19a26f',
        'et': 'c0f38095c8c911c54bd45963f7b43b8de46ad4984dce5ffc5d926582eb7d86ba',
        'fi': 'fb4ce4662fcdb830e5a5f21ef4c20f20228770e4d94ebba904dea4e0a8211f3a',
        'fr': '629ed271a0d2f07d5b701b1a0cf2d5357ccda0c0bb468be4d9e5dd8b4ad33b4b',
        'ga': 'ee1b608cc179932252b68e4a7d8e6785c2cd7de83aaddbe11ea91b4bdacbc766',
        'hr': 'd2228b6e52fbac5f6e877e2c9274812a8236fb221957d9c61567b42de7d97685',
        'hu': '0043f1b3e04be68a81f3d39482a0f1bccaa8b9d44ad6d560e86fa15bef277fba',
        'it': '4635dd1b6e31442ac6ab2fcd9a5c2b441a78facbe2459ad4c170e75fd6055dd3',
        'lt': '0c964fd4c61415299aaeb5c51f8798db090840e4612b79204dc2265c2bccd130',
        'lv': '23affe1e6d1571bfacbc75fc6405e6af22aed7128b2b5e7130b57c5474f3a827',
        'mt': 'ab04466119e28a6874d8e84f8036ba9bddcd77c8bcd5bdc7bbe4778537933136',
        'nl': '123b2cb6aeeffaeb6132f508671915d666e4bec6c89b8bd8608a3105ea26f39b',
        'pl': 'b61a6c17712bfb3c2a38051b57a332ccacc9f0050811ea6ec62c0daf90c451b2',
        'pt': 'c1f8b2ed181e2c5c63264c02b6fcf199b6f019820f06494c11c4dfc5c38c8731',
        'ro': '77aab8052aafdae79cb76ef4de543889367cbb6f2175a8e274e712df8de56451',
        'sk': 'b7cd2d0b9c68eeb9c34ee7a427185169c6e6bfa16739cb7a1b1a58287a123e03',
        'sl': '60f0cfd25fa261cc68c2d4dda3780601ccdcb0758ea3743d9f314934de9ec92a',
        'sv': '202b55f85a19eb172061c0f76c7d226dc2b04e8e1e5bee1b3e4bdb92a39c2d7a',
    },
};
