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
    version: '035f9f23a71f2340',
    digests: {
        'bg': '762a32ed83609b82fa986990891e5dffd6d0c273a7ef96992b3c59f8f65e64dd',
        'cs': '94007a08d8af0f6c063c65f8d3a0930444d32dfa43c6613e858cff984e453104',
        'cy': 'bf0c0fc483b6c00171e7894cfc90750e7b4bdb8cd885a50d511fc24be0a07b61',
        'da': '8d8b3c5a25dae966a9b68db781fb72c837e26005e72fc07c94ea6499c4444c7d',
        'de': '12d35ab5fa7f9b0a0430e35a24142096b11c1b8050a4bdc84d1a30224b0516bb',
        'el': '031e9b191793ce6557a2dad7bbf842f4387819f1b8ee1608da54decb3bc3d32e',
        'es': 'f7715240affc809675d1c3271d32256348e17ca020e34cc72d1fb715b9917a8b',
        'et': '0e463b36b6e6989ad623d0cc4f577d23c1fdb8e1786c00640ec2c95c025ec4b3',
        'fi': '73d241574361f42940121d3a10795659d5078b7058736a189a65e5c66348e908',
        'fr': '9e9a8c90d3a61eb30754f0d5228d8b56ddcfe8ae07929ac75cc52b8873eb60d6',
        'ga': '7218cd8a902b9917176b5928930d67ab3ecdf42689bf7c2ecd6fab26151599e2',
        'hr': 'd80c87ef02cd260b73757376e557f513f92edd0bba43f6d670043b46d197208e',
        'hu': '288c4fbdbfd2a559362f28a64b784e10e225dec6c7e1850b06af80b6a1f8d544',
        'it': 'ec5004415a3392c28af641ffd360169a460c97757ccbe7dfd7a03adafff6c383',
        'lt': 'c7ab1bf297c511df445d0e8a36c93bcea99e3d1c1600f0ccc4d38534083c89bc',
        'lv': '74075e8ccef127be7bca368414edabde1999fd06baed6202b81c192f00ebdf71',
        'mt': '5e604ed4bd7699f3d1b3fd2f11c5f0518d721c9d94ab50b3cd890b561e4915d7',
        'nl': '47abeb25f0ef4f1f515080cce1ad0194ab8deffc4046e65be4a25989b68f6626',
        'pl': '0a62f1305882ed9e3a4a4a8f1bf26056e1852b8a9324e17cbee68a21e6415611',
        'pt': 'bb3ef8fbaef92c51d1b94049af15e9348a2de8b660d29c78c9cdd572bc94d8a5',
        'ro': '8253d651343ff63b07072b6c3054f5e850b724370f772b77306972dcd671383a',
        'sk': '0b1fba3709b35f188fb3159c63b76f7a3feb80caeed07272fea85b96adf157be',
        'sl': 'fa6026279641318ad31c2013891809d01354c7e0b156b3fbcdc80b45e12d3ae0',
        'sv': '8692f059d6ae703d914f3a7c72e78dde3f187db205401d756b6c962b0aab41e5',
    },
};
