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
    version: '02fc38a8eb20d759',
    digests: {
        'bg': 'cdc46c267adae70a02d539789a9d161b703fa9cbac5506bc005df22793a9442a',
        'cs': '5e361dcc493b9c5d6edb2eaaf0a95bdcc26f9f14139449341531145c480d34d7',
        'cy': 'd4048df0db3d242dfa88b9369e556a066f9a8f3e9664e66c12c8f7e28e7fb13b',
        'da': 'd83c8a3eaf768d7d49b69070172d32c21544329588fe8c9e86e04131ff3dae0d',
        'de': 'c45e251e8023c960cf5bb0e36902f174d4c555c842c854c7060cad16a8760d7e',
        'el': '5f36401512b0a7841c45b75b68e42e872604dfd0ab9e314505312a47d392d5bf',
        'es': 'ef56813bc5dca915a6bfeebc107c65f56978f5671c3b1335de572043d2063fe6',
        'et': '6614b5fd42f6d7a318820d8726a274a9dcad62f4af4f077e26f3537addecf158',
        'fi': '99229f4266835acba0d90a7a3e7684d4dfa3f6f0ed303b27f511c53a4dd7d9bb',
        'fr': '970b96dcff5493fa281810172add7a47130b3620dff5b885efe869f8dc5969b4',
        'ga': '7aa6b348594730e1b113d9e9e4c8b3fc5693018287794f10d9ce8a35dc6a074f',
        'hr': '4abf1a05586d54b6df10aff4317e0e79dfec75b9ea0bd8dbfea5df2b69a3bd82',
        'hu': 'afe40bc0a158b76265dd5e5048bf325b63ebf54182d3b98e2d361f826521ceea',
        'it': '9b0e60ba9c88243573bd62b2500b0cd69731ef6306ebbdbc7ad1cef11d7b6ba4',
        'lt': '62c72fc449b936a92f5a03ddae50e7e662884dbdfe215333e91c08fdcdb6aca6',
        'lv': '483bed05ebd5817d19ae308c05a05a27f18700de551e4c0b00ec7cc978404612',
        'mt': '462e1a141f861cbb4232fb9036d0e757197c37032475518d8008dbc2acafcc50',
        'nl': '979b6809d4845b31c6ef28a09788698ae296743a08a4856fc32ed90cfa5d09f2',
        'pl': '9641abe52c024ee43ddd322581c33231f233ec36f0b0911b97a9c2f0750b1b7e',
        'pt': '8bc01daab59e265e76d879b8a1e06202b6b384eb1c76cdf33189843185231068',
        'ro': 'e18775e020a47bcf2c6493ec7764f86ea0a922c7a1252c66d9effa1a84c38c7e',
        'ru': 'b51ddc27f4dd59644983e5fcce19e470e442e6060894a4986aa5d0fcedfda232',
        'sk': 'a7b5a796613813f42242b7668e681da283f010c3818ae2fbdd4cf8fe88b1d788',
        'sl': 'bb3783b92099b698f4945563ded2130f9e53b6f0e598ddbcc501d17ccb7a7438',
        'sv': 'f9ac533ca1a0d881897ab858ce1941e41b4f7b0975b4eb36670192611b805a6e',
    },
};
