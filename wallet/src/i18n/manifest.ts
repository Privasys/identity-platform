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
    version: '9fea21b68389bc61',
    digests: {
        'bg': '70992ef58fb8a4fccce55907b41e0f0ba13d6716e83996c4a954dfc2aff16339',
        'cs': '56d1178e9b58f07c1b42795a0179af2f4e948d0eda778348512eda4318f6e5d4',
        'cy': '81978d24cf0c9f69d956f21aeffc7e21333e7b1daebd79aae544f60d9a0ae271',
        'da': '0f9f056e804de137f6752992586708193679b5b719f6914b76dc27c2297f7dec',
        'de': 'a73a2208dc3d4814455d6b514d41ffa940d07bb5d7966ac821774c59e230d2f5',
        'el': '31c6c900bb24cd4372066455283d820f7c4c185a3c411aec988cb7f2deb35d15',
        'es': 'dcf0da7f59db29206b6f2377c14984fc996b4f87952155a87667c43a66d5583b',
        'et': 'e4e6733804ec489a0f555689c9eeee099f1449f93663094074f38b6b2e2eeb53',
        'fi': '1df58ae784951a2d6834e599818c3c1741550ddcdff747e5c7cc8c0306dc8e3f',
        'fr': 'b0cd4c302cc1cdf39d57303870039fbff816b8b216f9aee31a4ac8d66387f6d6',
        'ga': 'ef8a01d4aa107cea8bd8b5b89093821b10125ec057e08159e767535098672862',
        'hr': '91658a68f463ea194e7454c163a98c2af3196ccc43658c0c5a381c114a8e5224',
        'hu': 'b87abd0a51b3c6fda5490e8166dad8a0a87dabde71fbd46f42abbf1d4f86c945',
        'it': '467646f063a132537fec256409ec14fdf43c697345628635aa5c1d2c62cb4773',
        'lt': '3c643bf21b76daa8fd9512e3619b8ea8b3f0ce1a6fac1f8ecc913325760cb22e',
        'lv': '68f1183690f0744cdb57df629aebb50f921836170a0e5c06d50d3fd4a15fb462',
        'mt': 'cf279a4c2a43ec71a2b7e8b466a808d750c85efbcf8ec403af7916e362163773',
        'nl': 'dcc98912ba7ffd1fb1f4d92cb0873d4dc3bcdd19a94e6286285fcc5287be9194',
        'pl': 'a06771e2d8b36de3819e28419a50d0c3a51224bf0dff2dc4d6fd61723303b6fc',
        'pt': '8599c45b92f9888e612e760c8ca1762ee898c7ccc6371c69c07c50b5cb046f40',
        'ro': '7be7917edc3a08bec630782fa52e0e834e5814575e659e70002832da3f7c78de',
        'sk': 'cdebef0c40d8647b891d18fb0fc21f91c78400007eaa8a2d272ee9a351c86957',
        'sl': '46f431064de6ac3582dac6e518c89b7f57443db80fce6d5e8ac86b26005b1fee',
        'sv': '921ef39319d448de9ab593cb6a85334e07b318a629230816735e169c8befe8ad',
    },
};
