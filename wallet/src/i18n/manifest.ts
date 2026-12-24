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
    version: 'c44f17912f2df7bb',
    digests: {
        'bg': 'cfe93e73ff1c94761833360cc558c07378c9885e1f9e7fe9cabf9b3a9420d81d',
        'cs': 'c7edcf868a8b7c94275ba00581693edb3fa9f9c818629cd3ff81fe8b9018a9a0',
        'cy': '6fc2e907b3cb241671fb62389e9511bd57130bdfb7659069dbbe7fe25259ae10',
        'da': '6e126c395ee2e8a3b8b8b777d74514ba6cef44f5448318f45cd977e130422772',
        'de': '7b0e4015f4b46f9d250f228d99dd00627f91a56d3b20550e389c98d4d20eb79c',
        'el': 'c7fb8b748b56cad247899b578afbefa79b0028fc3c06b1b14a00b98af13345c7',
        'es': 'c475a795500b44304f6035616ef1a20b0bc4619724916a53a1a0e327c0001464',
        'et': 'c5659ded5968b8d24f6d179b773943f043d09b78563de2d580761a14e69453ce',
        'fi': '9df69eeea22b9639a1bc6fcc6ff1771ca1d49d0f92e029e4faf8146a02bf993c',
        'fr': '4678c821580786e5a6a4a73bc833563f698c60310b651cd1b369968b29ca5ae4',
        'ga': '5424cd652c09c16965911131ae598fe1f7fb61bc82b291b83eee784dce1e6cbd',
        'hr': '5cf48982bf48fdc532a7237465cd2ace8935dc438d42c7d20f5a8e723fe1e118',
        'hu': '39d3eb4fc4dabd7ec41be1ac71c2b180ca68bfcfed4ffa1e263c6cc97753b4c3',
        'it': 'c340825abbb0b20e732e8ccbb75d7d179e250023d6315b9733d316f69ed5a8e9',
        'lt': 'f5ed0295848b3547a36a459b22822d3082f8b6b85f3847ecb1f1681925cb5797',
        'lv': 'bcd090c88f56c1528883dc3e2325ebe54c0ab2286902ff877c04cbe77a05764f',
        'mt': '1db4e5637dc7965fdac83ef5c4cab9ce82862f7a8390a9f80e80523d04d4e7b2',
        'nl': '1a9b765927ece58ab4ff88dabdf7ea2a1af88d84fd1db5f6f260eeb3dbb8f5c7',
        'pl': '138a1793087861b7175b75de1218dc1bde126132a549e4cd370d1ea0c93340b9',
        'pt': '9d3420fe04dda7fe2862ddc3a56757bac7038a968150f420ae19b48d33cb9925',
        'ro': '805910ea08501c855aedc679910c707bd8659c8785149db5340e5e9a74a38ff2',
        'ru': 'e15578f45d7402ced8c2a769581410b47d835f3c767554c7dd2e9880fef18d16',
        'sk': 'b13eaa51defeef7011a53929d7bf6b1c8111e066c19174c4062c6a5443537f41',
        'sl': '9cba295edd50bb05aacbb4b9630d7929e6012270e7a7faf3ef2a06c6d758a05f',
        'sv': 'cf4cf2a2bb51b64e81d217bfe7c230baa4e557a4b0691594db6e3ee1491c8efd',
    },
};
