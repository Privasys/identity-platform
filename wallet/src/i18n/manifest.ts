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
    version: '9db8ffa9704f0fac',
    digests: {
        'bg': 'f063e8f09f526676ce358a9b1b636b52b07748ea3ab2f3b48b56fd57f5d579ed',
        'cs': '78fc8f416c1afe0e82b169bc98859603a02fecabcefe310ed204531351b01485',
        'cy': '8b724b1c5657b45acc96ad9c15f97e679b7b4e8d5c6d77a280731d379794160d',
        'da': 'e2a498f0ec4868a59499df10686926e30f941cc6fcff832d1fa63d1897c6ca10',
        'de': '619f0afb4f3309b1e065722f75cd2d1d7635959b27e3f040cff8cbe981821ca5',
        'el': '664b6441c20b8a570a0eaa7d624ec6b33077bc5d3410e638c192f7d6060423b1',
        'es': 'b6db2313c5cbf9a86ae6d204b763a413d3bc9bf761ea7c3480c819f9c80d4f49',
        'et': '6db24080520ac243956f4c43bd4d2175aec5cff46d8a3d022ae9b62a42d43718',
        'fi': '3ecd302dd420a5b58d7f25a05e110d5be313a7870ae6c78937d0382b9f2735b4',
        'fr': '8cc17decfa605e79b93f45f59236e9c2c4e938041e541c73f2072cd5ca02dcf8',
        'ga': 'c1ece6eae5d70c93686ac6a5b03a9bc5e3067537bd87798b0d5b3bd227c88ea9',
        'hr': '737d3899c04d437d4f01103097238570136c46110463511ac3f4a5c720800a5d',
        'hu': '94495b6700993013ad313e4b4e5ba012e30e9de9da41bf2d222801b2f5e564f8',
        'it': '09d0732b6627082f6764c85b454351a04e574ab819d386aca1a2927f36436ab0',
        'lt': '3f3682de4daf14518a3bf8da4c33053545be81c5462e696b7d1eed2781fad3fa',
        'lv': '2444a9e0d778bfce93198ef8334fdb21fb7e1de0aa65882bad8878f24f55c3ae',
        'mt': '329c80795958d548c1001a725c2c30188da0b4cf403665d63ab39c69e299b9ba',
        'nl': '2aa164211c447481aa2bb97d2c67c2a92cd16109a6d573f12f7e3d403a46aa82',
        'pl': '61086eaf49aa281f94e786adbc41c238484ef21d7622ff52f980c0d777432693',
        'pt': 'ebc07074a760fa12246947f7994584caf89111d185963771223b6a975f81896b',
        'ro': '7d9432b732ab4426b043a8d3d39c5528fb0ff85553a288101ef824c3d8b9c84a',
        'sk': '4421302667627403118a6f5a80f14fbfa5a6c2c31ec013fdfc113289f3f2da4d',
        'sl': 'c89bb17eca757c86b0c979a80518e0e62d20e9d1d37e445043ff8ec10a5edb49',
        'sv': '6b04289f8461b726f7a99ea6abffea9dd05945ccb368687edb02b66b7f8f0a87',
    },
};
