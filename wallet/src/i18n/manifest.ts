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
    version: '038a6b215ed1d695',
    digests: {
        'bg': '14b1ed4521be68c9bc705873a5983aa83603171d469ef759d1cb3ffdeec17463',
        'cs': '6835fd6e00106d05f49772090c52939c92d722b4334262243556bff7a8d3fef4',
        'cy': '10ac30ed7522c7b819d38886b7778a3061448ca37eea85e8a365f77da5a8ed10',
        'da': 'fa23b4b9f5717e0d4e617aa32e226e2d6478455c27c77f3eb9547e8caf2c27e1',
        'de': '2a06a9253d47f632348d9309f3b776f081dd423489bf885ab9bbd79642dabe5a',
        'el': '52b7577c82c66931ead386760de9f64694ef5f886cb176590bb9a8dcc7e9fd0c',
        'es': 'f72f2904d3730326d892f37fe625f16a714d585512f5dbe30c59fd9c6f27aaaa',
        'et': 'ce709f73af6ad7b748a8329566df60048c22ffe4c77421fbaaefd0f6c24ba4de',
        'fi': '876017993ef8d5bc0840a86ac2ce30baa73290bf105206da2478cba9895ac085',
        'fr': '785a931dab55d4414ec52345e6f4b052ca591ab4ba81767560bf0dfd53e87c70',
        'ga': '749700161a357295a26af9ae16114082fd15abd2b000430149ded2670abf12a2',
        'hr': '90f8e50eab639df49e2daa64225aabed46182ac41f246c8591b9bdd7748f4998',
        'hu': '5f19ca3a83d8ca0f61942de12219742e3bfcb24e7aa510aba8dbc33558f8d361',
        'it': 'b781f279e7f6bdbdf92edeba1d2e4117f52002ae56706ee537c693432e6b6f46',
        'lt': 'f3f986025318165e611134b90c081f751236b3cc7563a0ea4478c1964f7352b0',
        'lv': '05d4f7bf2eb16911f9a7105424fa71a2b1e48cf0333ba8f8f31a0dde25beb2cf',
        'mt': '63837833c7a7d9b3c9fe6e77201b0873f37385277316e7eb8e324d2d1a6feb8a',
        'nl': '5f76892269c6ef5431d81fa40bdd4f8aba9d5c09f72cabe1c3ef126aa4c98c68',
        'pl': 'ff4dd0badf522d1afb5ccc7d57ab056a9d16c35a59b1776710a8a6f54b7d60f8',
        'pt': '64737855a5d4917ee03a31b32eab4bb53a027fd2518355d8c0d52bb2eedeca45',
        'ro': 'a4b55f01bad080a7d31e011224807d397f8454249547290c80b9ff14b39e68b0',
        'sk': '6177958959e4dcc1b302fc30030ed06599f40fa19dfc045efcd33d687c7a9ea0',
        'sl': '5c85c87b1280355693f8758d7fe06413a59d6aebe8612fd0a25beb90a08f7fa7',
        'sv': 'c554f0becad03880426c3202ebd74fb9d7821f016bc9d86fa6de83f0eda311fa',
    },
};
