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
    version: 'ab73bb5bd974a0a0',
    digests: {
        'bg': '1d14adfed82b83449b8074b79afea58fcfe33e914e7749d593875b8e1dc179ea',
        'cs': '1571e32dc6abc9987f748e37a4f3c0aab8022b4dc7368162601909b55fcf5c63',
        'cy': 'b8354b9823d6c95efe8cd05f26baca9615037a9968ae504b56c0bb387b0a93de',
        'da': 'e9cc37e94860bacda78690418d57a8667872dce44687157f954092ed77081ba2',
        'de': 'c191e61093b2d380891a756c3c547724ca9be4e8c469982a6de978c9e43222a2',
        'el': 'a89954b5af607a8c9f96a5d4a70d959d04d7bd4449891db711f1a9f6a248ae1d',
        'es': 'c24ebae81ef3a247828776546db1a773d5dfc91bcaaaa265d10d27e3f9bc66ed',
        'et': '839ed4471bf0b9399986e9d9e4706aef4b08c2e4694dce5dc891b92a9b9683c7',
        'fi': '6ae5cab7722e5c7d44054ef2a2d4005b2f60224047ae56483e7349768db4179a',
        'fr': '27aa685b265b3260740223d2f00540bc0f61a27ea5048004a577065ffbb09072',
        'ga': '45facdb694b206c45bbfc7e5508053f54067f67bb993c2c256edc901bf297f50',
        'hr': '7aaa8093ab0c187c1ef83edb6b64f3eb70208bd6ee55d0a7a87553b9ec956605',
        'hu': '4012a9835b7487f0a41982a186ea7e94276d110195a0c5b14a769a1a9996f985',
        'it': '6b6a6ac810fb4da00e2420409c74d6bde80bfacc80e28291ccd02f49e33fab0a',
        'lt': '182a4781e740ffa6817ee678eb86d9ef93c11d8dd9221d10d704a0ee803be7cc',
        'lv': '0bb0871be3e9baff4e07e8f5ed0b8ef5c93086ff05d06a9785d60df4597d6858',
        'mt': '757299f34b9aa772c7b81e2d102d55b6edeb5f7f5cd473ac275f7b981e5b5f55',
        'nl': '6b5b917bf00d488eb2101c8fa148a1f09bf8f7b4e84991967ce2126448a40a40',
        'pl': '1ac67788e27d06a1b2be824cd1081d2543b8da297b661d087c5b89b0872b4702',
        'pt': '8711e1bdb24a23abf35e330bd3b275e80b2ab76399acade9e8103a95a52b480d',
        'ro': 'e69cb86a69e52a186d5f5ca2093d36343ce07cce295cf5195b09a70697a21fb0',
        'sk': '442d7e23c9eb51de1cee3a5e5d77d12db5c11e3a5928fa9cee004b5d5da366a9',
        'sl': 'e1d4723c086ca1c4be6ce053946bf16d27eecd032f287eea2ba4511464bdb617',
        'sv': '2d2d6cb16bc82de8fa5d022475506faeb76c4b58a5138612dc9541018f874530',
    },
};
