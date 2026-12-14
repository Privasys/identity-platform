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
    version: 'be88a22020fabb49',
    digests: {
        'bg': 'a244ea015ce31993e289a8f2bef3d10d47d36f396f8d6d8cb7d22b77fbe5dfd5',
        'cs': 'ec1d2e148f0e0e330bc17376002b642c9f265b36881194a74771a413cc8b557b',
        'cy': 'f3eda25eccc8953993d990fd4c9df49091ceab611e623382929a8bd016c89f79',
        'da': '9bb6c5928f54de55bdec6fc7f76a6de8b70faa7f40eb79a6a55725f1703e5ab7',
        'de': '68f2fd8b704892daa65f7b9056a56cd3225d8b08b080be1625c3ef53a6af6f1b',
        'el': 'a865c1fde57658aef04f59d86b098ccefc01ca42b16e0c22359fbde249e968e8',
        'es': '8a3566f4c25e6a48f808451ec0f2a0995b08f7d351fdaa93ec72b43f2f64a743',
        'et': '758ee15257880e4169f047f9948f3bb0f605ad7379c00db0e5c7ad23f9a7aa0f',
        'fi': '4179a1bcb4371965bd5d2b3975f864a1021ced35413844859f90c3d07ee3cee3',
        'fr': '36dbebe40e6d2f5bcc048a13ee2d90af72cac9ed07144c8edff5988fa5ddfdeb',
        'ga': '2cd6e9061de2b390e32f5f1f73ab2fc49af7a7957d2b8ac8876d4e180715e3d9',
        'hr': '4a050cdc0dae9f2e1ccb852ab648d9275591cddf0091b15b070f9d1a30e7207f',
        'hu': '129837681f00227610705e9be60099b9e87b49a9a6a92d04b6dfcf652418cf31',
        'it': '48ccf16443034f37c39b134ddfa38d701061fd3de437438e0be085cf630bb9ec',
        'lt': '98498b5cb91a1b21d51f74e1c892918da93d81bd8840be4d2bf7f9d0f8c6e3ce',
        'lv': 'cb3697de27bddfeaf539b1d0fc23c315e9280d6e59453bb62f37f1e30ef7ccbb',
        'mt': '5050535d0dd2e0bbc4c1f68230240b2fc932cf73be61fcb45307b0067f595dd7',
        'nl': 'f7cb0b8ba241d114e501d0fa31d160d711b769fa72aaacb83a545d3ebf1a5531',
        'pl': '248e5d64cc8864fc5ab7069e90b4f4961c6bfc5c333249906de0ea935eb3d560',
        'pt': '3ed3739fc053ebd5c0fe8632f3d641f2ab24e3d204fd62c50a7744c15c5c327c',
        'ro': 'a3218eeee83ca0aeaedbc411b96df8751b984e684f097210b774ae341d471d3d',
        'sk': 'eb3da386f8c1db1406ed1a2d7ebdc0a7901972943b54d168b4f2f1df1ab4bbc5',
        'sl': '98b21b550f2dd20100948f6b5d71494104a164e93987698995bc3c70738d372e',
        'sv': '1b9ccf9348be5d5af272d3f626ae8cd85244fc3e35d208ebd09ffa2a66097d9b',
    },
};
