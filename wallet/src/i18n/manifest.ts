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
    version: '379605d3d138f79c',
    digests: {
        'bg': '4506e0ab80bad5deae48ae80d64e89be1b31f4e3cb9259c25aa90e4dfc2df371',
        'cs': '91ccee03d2f1ec9cc687cfc26a781bb16dd3a615e6e86cd0894ea76c6997ff51',
        'cy': '364e1712429ce6afb4ac9b70c7e035a0db3c2c432ccb72efe74ed3404c588b0c',
        'da': '23ee6b56f845a37031202c0f0b462d10f48e07ff0fb5088072c6664e9727b325',
        'de': '01abf00e867f1374a27d57e7150d3ff381e0e4272e58a871f22088f75b29e634',
        'el': 'a135d4ab1e679f889d53d717d66104987dbdc1af7e2ab7780548a9af9d9ddaa6',
        'es': 'ceade0da306ea1b12750650aed6f8afbb11d974da7100ccac94f5ad572e41161',
        'et': 'e43884240a5928c1e437c14794546692046bb24c971cb77dcef498e7cdb26172',
        'fi': '7c7f0702bb0e9674fa844838e5c8a3aa5ae8259b04a01c8c5a4f1b19953ce8bd',
        'fr': '0f70887abbcc1cea919a95d2a0a4076e904f7a05e64ed22075911284933e36c2',
        'ga': '990fea31ecd54a773db2429c9787b15d984aa300188fd4a0ad215ec72af32ae0',
        'hr': 'faf7f633f87593be8f6ed301c1dfd27ec552a1b1d7afbd8282915c48a3b6a1d7',
        'hu': '567f31130957b6050f681d3a4b7f4e50e8e6f0999d4fd5185825523b9719df9c',
        'it': '94bc73558ec7306735ab6b4768b3e81ca1c26acfe93689ce3557201dc3bad860',
        'lt': 'f17c81a5ee0f2de1b47def6dd4358530f0cc87f56d047b11b9faf5f73d153b81',
        'lv': '05cfed31f453d799edc745a74fea232640972e6c646ef8138147e46124e3805a',
        'mt': '54a354c3541a60506d1606950ddcd05c2b50e7bbbe5d0d431569bca264b062b7',
        'nl': '1b50413f39e5b2fc555ab224622675bf3e54b67ffab504e1cf0776e09f609894',
        'pl': '3cf885fa512c178985adda20c102791c58a6f016f6ea917db4db5c9bd6ece535',
        'pt': 'dbabfc077a86c5bc14c1ba312e4869dab1df33bc21c9e87120a947cbb61e5246',
        'ro': 'cb7c75516c517a4644291484f338580b462588096b2b691f1b9f85d2b194e171',
        'sk': 'a05bb3b9c887a39c9de227a54b1e5b6d4d896d6f87e68546617ad786c18be432',
        'sl': 'ab4239cde30888af651e6541d73666db8c88a4fac9117961b881c8ee31654245',
        'sv': '2abbb7c2dcf6859a9135061dd1657e22151c1219bf232303f23191d634a7ac13',
    },
};
