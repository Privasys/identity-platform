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
    version: '8d4d8048fe1f3252',
    digests: {
        'bg': '903b14bda00634b340102a775cee566eb4eb7f9f349aa07f5e0f84c27b6a88c9',
        'cs': '3dc34f89eaa4987637616b4c35b4ca89978bb58c4a274e3a81a90068cf850275',
        'cy': '582c9f224e9b434b24b238c0a3c9dc115346ffed98f46e6dbe3fc5bb17c13b44',
        'da': 'b91a88dffe0074e739fdb1aa32a89c7c2c3228f08936d1af59fdbf1837794be3',
        'de': 'd38c163cf18b370dd089add196f05b69e81197d00d2c000072d46869cea55046',
        'el': '40f75b5c77d085111078a1f1252e4f6ad215a2b9cec6020a29d7e6354c246632',
        'es': '55a8e4837ab4d22286f5fdc87086bae8c0b215a1b5063bceac0a3edb31a483f0',
        'et': '9ee2cf59ca4756f1dc02c9c580b9644725978c9aac1f71100bdc3b58f4c538f8',
        'fi': '4efc8cd006b415cc9d376bc7326fa4e048efcb4ad7784552cd49522ed3eaea52',
        'fr': '66015438853e936750e2de62044e42221e2134d9349082d2049fa3e6b96ef392',
        'ga': 'fdaffc3ca9783296c4317f64247f33df62b8be39ab217de3c77f8c7757beb6ad',
        'hr': 'da852511e2916446e3efdd6b16913529d2feff9fca3dac3b8edd5f3ae5abae37',
        'hu': 'dadc8e87e1d08b03c6ee20a1836a27d11c98aadeb56b932597a5212e8686b16c',
        'it': '899a227df07e43b8d95c73ef776477ee7938e84112184f384ec8775af1f1da37',
        'lt': '96828142aaa39dce8f07a043aa3b1e0772b3e7ef254ec4bfabcb01480bc746cb',
        'lv': '33a4327075a9ce46d165858a972db04c6bf613375a8cc8d170fa8c6974c02b4a',
        'mt': '4fe1175105d6e97c5a7873eaa6b12ad6fddb3d7d2cf09a2936b61744a2f22f21',
        'nl': '50588ae136be592b025f2ee2a76b56f827475b81daae3a750e3d74b0da93a765',
        'pl': '95fe2e7e4f0393ef95af5a41853439cea864b972ec5674417fdcc9cc29644941',
        'pt': 'cf74acc0e7d60cedb2ca6217bfd770491a51314ba3fdf5b1f8e3b343b1c65f13',
        'ro': '536005be4c344e526c7c4ce96993f8100207c4e0f25453f9f4596c2dc998183d',
        'sk': 'a72a66ef54a982f8923b42bad52662ec01d613a0e707a959334e3f7c7d2b32c9',
        'sl': 'ad3eb9f09f8ea6392fb407be48c4dd768bed8f389a680e9fd41b982a6675212f',
        'sv': '2aec7e878742968ab4f3dc1066b646ba6e7981c5d25544b85479a582bc3756ac',
    },
};
