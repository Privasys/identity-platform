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
    version: 'dac9c289eb79088e',
    digests: {
        'bg': '83753f9e704740bb3e6fcd132c0b34c2479ff1a10418edae6ddd505cc3fe7efc',
        'cs': '449c9b6944befeff7098da446166c3bd090751041eaf976f72a3496eb7bedf72',
        'cy': 'b972f963da44f880765dcc50939f5209c1e4c33869a536ce4ee2f4c53801864a',
        'da': 'bc8a3dfb5397d3ce5326a73040c6aed24402db2bd2846c6d197556ee57d03554',
        'de': '3841f21df7396bf3c1a7259f79a60c96801cfb7180313448e01a3a0f36593fb0',
        'el': '5d10431bdf45d8ba218696b9633eac47131c28c88cbdea505fe8638a65b31812',
        'es': '2b0491b10f1f30f3bde739ad5ed81f747aba4b0b5761f3af26039425b87ca70c',
        'et': '8e9f3d01f2bd265829b65c52c74a3a801905b3b44968a14091f98d78c6444346',
        'fi': 'f6a6f98d2a469714b4f17f44466a770f7935e8ccf51d9a1b54bbc511a2a143df',
        'fr': '740deef685ad29b80fb94b1d4db8ee7995ddf207f9e49dc71bb59cdcd4978ce0',
        'ga': 'daf3b084bdde4902876a9e1c6957b0da2fe1f5e55546b44e4b66e057c7de1a2d',
        'hr': '034e5fffd86d3114cd522e7784db98432e48ee52337c7fad3aeefd4930d2bad4',
        'hu': 'd62459b194fc0693df1b0c33c292ca512d74c4428cf3a61fd3e0562a797ea568',
        'it': '763b3cb49282e8e44f43670a4e165d4e791258bc4ecf5fe533b2ace1eaadead9',
        'lt': 'd3c290eaf0f85444bdbf3d4ceb1caa05145cee57cffc1072fe97cc8571ba9453',
        'lv': 'eb4fbc17767a9667c4a9665eab744ca27b57b901f4118f39ad781365cb448214',
        'mt': '7b86014b2ccb92c7975c856411cf2be670b43b5f38941cb4e2d8c93e802a4ee3',
        'nl': '53e3d1578849b8bf6ae31f2862b44fae4dcd1b444dce0210b7403c1881c58355',
        'pl': '9e1e30e2e1f625d57b7170bfee97048ed1ed4f6fb660d01b246347098f4837e8',
        'pt': '5551bcec9ea0d0bd9d124bcd45b2cd667c74df7a05f9d4b78584debc52ba0ca0',
        'ro': '7b2429d61d8c95b278002005e9022721be11903682b9117c8ebcfa3e1bc83a19',
        'sk': '2f5a5dff36c93bf5ed6819cdc91414a46e0aa4792af687587852cf98094c647e',
        'sl': 'e9e21c0cf284d94435aadd1f428c2ab3ad548b75efde0937e764ac3d80eb1ab0',
        'sv': '4f8ae12264b03bf66b9fbe339121076c04d30e4b6ee70cbae7179f2b920c1f21',
    },
};
