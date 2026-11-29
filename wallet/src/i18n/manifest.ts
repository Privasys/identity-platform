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
    version: '7c4e6025edb83566',
    digests: {
        'bg': '0ec37a9b3ed1bf7209d8389932989affa59669019cd0e7038b6278be92a743f5',
        'cs': 'cc88c8ba8188ebc1388745bfd93c7e9b77103ede1bb997e0af6f12413fd15ee9',
        'cy': 'eb78bc91400e3bd6237fa5bcc116ef829561f1d310778986f3394341cda8f485',
        'da': 'c9a97288c420f3af1105996e45263577d1221487158ce9263b282e6db9869230',
        'de': '1bad3479855d6fa495facab6214ea56c787b517ef4565686a9fe6c5e0c17d327',
        'el': 'ee69874a6003b9102b33b7a065ab0e471d3ba99272d2c4fb4ca07b1d39a0ca4d',
        'es': '03d93ac379052437b2bcf2312671ef3038a8c1bff5163e055b1051539c75df3a',
        'et': '849d819fe4c85b6245be55f791b610144012279d4586db96792da04c93c738ce',
        'fi': 'acf521d741bff1d223d9a8a8be4867a3424858222370303315a79098d0602ba5',
        'fr': '94f7442d03fa386297ff0ef5f3920ce34c00d462d53109173f0be35469b421ce',
        'ga': '433ca0a302d451875834c1460c01da87c887be3716d1b3e2a1c6b2d917628f9a',
        'hr': '10bea57e11c7c458c4e0e276738cd8d6107d07147310edd7250c74d30cbb4f8e',
        'hu': '49e4bab05af24b7aa5434fa57d88470929cb2ef7841490f45549f73935e818d6',
        'it': 'cbc7b0e022b42babdc31a3ef156da693fd682dfdb8f9680bddea371f757650e1',
        'lt': 'd26884934f48152745029ad4f0a11521746e45662515610e8c7101bc0175e891',
        'lv': 'dd4851ffb5823794f4fe73ea18550064e09721dac86868301c6f348327985f72',
        'mt': '45518fd02133b84705fd0f8a09676b8c824f7999b5dabf6bc127a0c08975f78e',
        'nl': 'e94c7469b21a58639424cc9c004a954667b223f30524cc7bf83bcc5a91f88500',
        'pl': '95b1113fa308854efcb4ae5f161721c820451cd14a84692a4813c3ed1547fd9c',
        'pt': '32743e227c74a09ada49b2cc6cc7b1391000269433a15ba4d87db4e580e1153c',
        'ro': '5abeadbcdeaf2d7b951b2de8a1911518f52f0486287c7394b673062518d405f6',
        'sk': 'faadcdc1f14daeb47cb725cad21d538858d20f2e0afc5a02ff99fc98d7ebd850',
        'sl': '4db1703f0c66f363ee04284ab5e2e31d6a3c35db0a8f453aafffdcba2ea04641',
        'sv': '43eb312bf317c9fb245e21599eee8d9db75a72813b56f731f362f15e285b535f',
    },
};
