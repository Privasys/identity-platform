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
    version: '4972622a3147d1c2',
    digests: {
        'bg': '38e933df21692e78ef1f788d8ccbcdc4c7ffff3e978aced0bbd22ef3ce2a3ff9',
        'cs': 'a00b1bee7053b31b4ed82c399a7ed88cb54a9b5aa524f7a05f963a482abb6959',
        'cy': 'f2801e99a205f318a7adccddb4591d94bfba44c5861f37e268cbc158dc59b93a',
        'da': '2b12ac88bdc0fac77f225b38fe5b2b10c756cdc31f2edea5df7bb69342a5a4a3',
        'de': 'c4a62a39ce784fb8c6c34e8cb02f9ba802602233150925ffe1b1a389be9e513a',
        'el': 'e74b7c50105d9c47a836e3edcff2d26ff152f469f681c7f69659407df9bbdc33',
        'es': '0dde32c45b4e45714368af886e2c0ba2f07a64e6e775b577f0bb0c91b7f14602',
        'et': '8a6a85a8aedecbafc48b3694c0c54483b6b6bb1588c028ba1f6c803d244f70cf',
        'fi': '2845a7ad91a2f0006ed74b89395ad97a7ff0e7eb2946db67e3e99e2df5150057',
        'fr': '61960389adde3200b4910f7bd79798527f14e676a9b8ee60734256a33a735796',
        'ga': '64f298e5e0f61b41d93884fced9b7e79462bc4470e73ef147b24bbd4921d2c1e',
        'hr': '961d436302538c708c5dad7aed7e051abf2489a943e58c13773b30bd37e40374',
        'hu': '078944d19b06303a9c45077588e11a2a95f7f25b529725079d89c0152571ba34',
        'it': '510bacd1dca40e6cb32428a46aa5643d2895332d7e9726030782eeb0fb268390',
        'lt': 'a8e4f2ccc47164439779b35399300bebdfd9801f6880a7c7d8d5ae5b274b21d6',
        'lv': '149d712c18dda75595630b47abe6164b598ab70e3844f6dc45b0a5b59c917d32',
        'mt': 'cf435388ee3295c6ce06128f3170e0abd40613cc696986dfad6ca1ee9f763e4a',
        'nl': '3a9f9860138d58bde20204876c55cdcff68df6ec46f06adf267b3b2b0c635a49',
        'pl': '1970366f26bdb3bd3dd0dbc8e34358d8c0de9d604cdd7917240557c15951030a',
        'pt': 'f1c51a7fc599bb5210f1e8a682cdc762dc33c4a1bd72a8cd85221a6d890d93c4',
        'ro': 'bd36a10eb7cc5f735c229add36fed9a6a2c72808dcb96d3d6a2740d07f6741d4',
        'sk': '06d8bed4a40e335c1254c6adaa39bf5e602fc43f8f60db439c57e391b40a99b8',
        'sl': 'cb5d0c558a19804bdb517fe9631cde60068ce9f1ad1332d9d702575099b83b00',
        'sv': '7d45f4ca082057e4d68d88399a54c8543b015c0fc5cf926bb8692be158535876',
    },
};
