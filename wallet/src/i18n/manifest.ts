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
    version: '9d25550cf31732fa',
    digests: {
        'bg': '06a4d7c729684fd9b107953287f81364032597a2cc2ac325c679bc0892d8a53c',
        'cs': '8ed6114a1f503dc8424263ef310e0ea7be3175339627ec0d32e7ef961c0cd6e4',
        'cy': 'b2b68eb35ddcdd133119548d5025e8c27e903c97b6c26a95e6467a33f583456e',
        'da': 'd52f9b1450c3bf18063961263d28fc49c45914114c878543d92f6e58a0b1395c',
        'de': '9e26e7757d5d171351b012f8dc6280fcbf04352ce27327efe1517557a62713fe',
        'el': '3d5131a92e51c14f9f040bf912bca6c82677daf0a68aa72e9c79f99db3fe6e7a',
        'es': 'e0ecb96cbadbce532f60389f4938231a4ee375f3fc1195a5891e6ff2d510457c',
        'et': '9691ee15712512e26ce75702f0f06c9da629c3977174446e881fbcd065ec5919',
        'fi': '3da5f5fb4b43747f4d529e2a5017fa375134a25db212d15a0c4969f5f739ee5b',
        'fr': 'e5a346fc96d12761de758e805003c9e6c3bb42309b707e0de77cd43ff2c43968',
        'ga': '758924752053ad9db51d25632b6fcb6e024c6b266c1097537ccc5d26a626b81d',
        'hr': 'a36739ae6948eaa907d32100c57a27398c476a33d77830aa309400c3edff457b',
        'hu': '764467e98758263e379f0910bd869a6f04e284020e9a9a9482bf8590dba9d6c0',
        'it': '1b7c3382e4b29de17c705e34dc78a02b0dbbcb11a075349065e67ace47ad2b41',
        'lt': '6a6b90a6e48c8e4b324813c7d8165e5b3def65fc6043c2825eddfac1ff5e46c2',
        'lv': 'f020e79fd0d005c833d58bf4832be571e74dd190f7572b5e1d3943166fe4165b',
        'mt': '47c51fa32d9bb6861ff37e8bb4d67363c81be74da9a93459f2e93b98a78426f1',
        'nl': '0cc51b222d6e93ddc9b87fa4c2d950073ecee8946df1dcac11f55bd7a56f7271',
        'pl': 'e979b52ed3c5c49f2a483f4a693b80b059a51788bc6cdd4496d39da9d6ac24d7',
        'pt': 'fe617fe375b0d7bb4114a1b671cb353833d32be7d5d10dd3033abad520487206',
        'ro': 'c25065eade5ee60a21b8f1615f997e248569b803896321bbc7379561292a63a6',
        'sk': '1111ff1fb0eff1a1dd883fcb0c4e796a257c2f0d6653f1949b9bd49a3d3c4445',
        'sl': '65f4809ac6eef5621b1bc290a5d93e518bd6b9a8246df396cf84e79fb40615f8',
        'sv': 'a753ae170f6db3cc08893c2cbc35093e32e204a02393ad6dc56371d3848216b3',
    },
};
