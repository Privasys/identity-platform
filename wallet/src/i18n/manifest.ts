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
    version: '15edd90ed485973a',
    digests: {
        'bg': '813dd5b0a1df71e48ef19a4474f127046a12a93bdc1191ab26b8dc4ad5604a94',
        'cs': '09e1508983151dbbe5b6904c7596dc7afac9001e8df9dc550cb036aa894545bd',
        'cy': '33bb80e1b43dea1c822384fe79ea129c0c3c5aae18e1e965c24a8454fc662ad5',
        'da': 'a0345d10a19e648d55ede1f41cd52859cd5d61e49b635e5cafd04d0d04f6435a',
        'de': '573d631c73dc6ea7f529d4a4f2d851f6726d183d9a5169b3b4fcc2d407d95a33',
        'el': 'b3fe9e42e6a618440660be86c327bfaeab5e4273698936933a1dd3ba68a79a5c',
        'es': 'fff485cb53107a6489723122741791ae6212b4f821a31b82f93891633cabc07a',
        'et': '8e43f609a37e10109321d0b2b1a98fe368f1ff53f608b5fb042ecc6455a068a1',
        'fi': 'dba70c0401da833f809866d3a735d458afd2e322d8bac4526d7cb55406b2db03',
        'fr': '22d88ee17245672d7493f2fa48c57d08f86eae28a07c68a933d2a64500b95048',
        'ga': 'e22f3c009c2006c3363fe318cea76e0d88f8cd1915c5ff20cc4f511e4e39c92c',
        'hr': '2ecdc88cbd71d7e7a04681f1fd64a348d08b2fc3cd56647bc4b524bac6c41aae',
        'hu': '51b2efcd2b655e5cdd738778cc4c4ad643a747c3416b9a56236cb6a3e31d0a36',
        'it': 'bf228e86d1a6f11510df1eb28b284213d0474e7dca5726ea12566fc9a7c74cd5',
        'lt': 'd2ee61781bd8eeb0c32c4cf4e52240bd783c188efda0e6474dc4b541fb3ebfc5',
        'lv': '9a321212034c5df3f64ab191267c766405b6600ccb1088e655bdfcdbca2eb8fc',
        'mt': '0d7a94cbf91b931239efef31ecd011cfa12500968ac309b2da269174ae324efd',
        'nl': 'd012c4b80462f5418e32c8985c4602f2cf1d1ea052b6331a9c6745c884be7f19',
        'pl': 'a9b8acb9fb9f0c2002976dbb851789bc455cf025939cd690d91f9625a3a8be58',
        'pt': 'cc38faa8492e423595a575383635e3addf8b29ee1207e88590d9823a903691ed',
        'ro': '65da0e82a18165b864ac1d23eddc159979698fa21901dd169c4df6cd3e4da360',
        'sk': 'cd3aa06e8f1fe53898f986d8cc294f358b2e841a5f929b87dc37027ec9bf3810',
        'sl': 'd7d526a9650d471f6c8a2457453a3bf5388b3548b00749f8b53b4b092479de24',
        'sv': '0a53ff6aa7fe0af4ba6caff7e7f5f98cf88095ae5b75a697fa60fd4d38f91228',
    },
};
