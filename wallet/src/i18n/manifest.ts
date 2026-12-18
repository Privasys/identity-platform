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
    version: '39cc94dad34e3704',
    digests: {
        'bg': 'ea8504402fc4317360d346fafa78c880dd195490841c6f1998fc5f4f3b816fe5',
        'cs': 'ddf4c5a80242d0ec8884b7bdc0b9c5dd12bbc1c0314325a4dd19018bc3c78c43',
        'cy': '6732f2b732243f5f21799ed42b42de9d1038c5e886623464abae40dd5ca517ec',
        'da': '88a7f5193e137a1a1ec99a60f1a92a90cba62ed21ab0f44538fffac0d1443607',
        'de': '1c2aa53c0e1dbf83a0ead7fedd8e45901ecd83fe6cd867d95ddbd89475a17300',
        'el': 'abf1d6e1e01ae4ef6835b12fc19bc262b7ce108e9d34a98e78ce8b1f7b4a2e19',
        'es': 'f2322ed2aecdc77952d0248f645510aa94703db942c2ef22aff8806f4c36719e',
        'et': '22d0943113a59d810ed9619d529cdf13d94caefc5dfb4e2c4b30166403bff560',
        'fi': 'b38585dce8253f8b6ae71338726f3129197c08b1dd064e6caf7a14950db7e78a',
        'fr': 'b071a5b16f4f990157cfac9d3c814e5dfbdb1eff80dc701ba5c9ba5140d50513',
        'ga': 'd26ad62f00d5a3ce920512f6ae4583e056693fa346edaba394943104fe76912f',
        'hr': '9889ec467cf6481ad36ec45731f2025fa8fea82e38bd637f9e8bbb09b695e26f',
        'hu': '27ffa3ed6fae521cc507397b2506a869b0f7aae110eccd9c6f423d5d5b3a9595',
        'it': 'd083e99446b4b5d8efc145eccd3086f0f648ee773b27a1a5473919cc866a1b10',
        'lt': 'd457b636bcdfdf3ac32fe3cd4552d2c45810be1939c586ec29b014b5fa1b106f',
        'lv': '2e0df06fbd540b9b37aef9b029df750140c3dbda1edb680b6eade957bfe962e5',
        'mt': 'aa33dd533f376d41ece542d875524f888ecd1e6d5f1564011c7345f4ec45b854',
        'nl': 'ce1cc3d4ee1b8d57357c3b22d39fbd7cd6e01a1e0b7743394db543f3e27479f5',
        'pl': '1c6f67386a9d8b4a6b35c756e115f0373c8ca149c503cd34da6cdc2cc4c10292',
        'pt': '339ccc890d435aeb7f9cc6f30d1830c86a785c4f770eeea97d302a84e1012f49',
        'ro': '32245d46c062f3bce355727804f117db5a9d572c006e11bee44ce7426660772a',
        'sk': '95252f6a154dde03fe45dd405db9ccfbeb0e4d72f34097a379c4188e6a5f8f3d',
        'sl': 'afa8aef0dd2f28d88ef399b1c2ef430b3c2aa8f17684ad6c4fb1a424aa3b4c42',
        'sv': 'e916dcf538e7640dbc71d827a09de5f54df6945cb0a45cd599683eb3ec8f98ce',
    },
};
