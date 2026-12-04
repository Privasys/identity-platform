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
    version: 'fe2db5e7e72b5e8e',
    digests: {
        'bg': '0d27ff325c67e91b09a7edc0e32425f76e868a9e5fd2af0e63fe3335815ba7da',
        'cs': '2500c8d24ced4735bc5de2912860e49063becd8fad07d440e26679182ad241fe',
        'cy': 'b9262196fa696f4c8a1a6c03e86d259d1a7a0818f323d0bcb1e8da3e8b2619c2',
        'da': '773c780688f85cb1f16cb8b405da985dc4931680da2c7787abd25f180f89698d',
        'de': '69f2ec51646c1d139a101673856490d1a982ef9df41f4759c8b0aeb376bf89a1',
        'el': 'c7fe7deef529c54b932abd964d974905608bbb9906b7a97d8ed423472dbd388e',
        'es': '8a53913095b5f90f78d33864791ac28dbef9a52389562a2f7b431cd5750d88c8',
        'et': '9112d4ae0feff988b54344ad26b16d714c5fb0422ddd53370b47f030c4b7e5bf',
        'fi': '7bb45df83360486fed35c3866b9bdcef720ad3b31a3e8d9b3be4fbc018679448',
        'fr': '218781185bc6dcf597753a6a6d46c426fbaa2f3cb072d413c4e7a3ad7a84d9b8',
        'ga': 'a4a0ad86889657f61e8926311c96bc1325f3c5136509a4d190a6586e00e8d1c9',
        'hr': '18237b986dfeb6721f1d39f553e6359aa4cd288de00dadc25ce81a069a0cab0c',
        'hu': '619aaeb9c5c3964d1c921604eb50c9912282c72b43d1401b58078a73d85bd30c',
        'it': '0908c85588c7d59817c33e9e77ae67f887b0e109af12a591e00ff1c6bbeabff1',
        'lt': 'd9e390e6b6fc11888f9fefdb7ec77f58eede866152cf2cd0afdda3011d3152dc',
        'lv': 'f9726f2ab1caebde72c10e4f12484c4bb8b474776d678fa9f06a58738959daab',
        'mt': '04b296903db9a543ef0e0a9f7e269927072efb4682059c4a0e6c203ca81c62c5',
        'nl': '1addd8f2d1728a13b8e9ec307f1ae15322822104e6e635f050b6b6969cf39924',
        'pl': '3e64a62a8d65773d514a730a00c755d0996a8b2896baabc97ad796456fa9f063',
        'pt': 'ddef85723be54bb48842c8c77a1f2b10d703b76f217f2c3e5b1620c9c08316bd',
        'ro': '708304080f8606ab6e691e9a0d32a469dbddaaee9c48dfb91d58e5a829b47af2',
        'sk': '3fec67477b5014c479ef543d50c1ebea5bf78f5a7d2c65f6bb30bdc3d042b937',
        'sl': '4669827ed913b0895ea9827d67563ffafc45cbe02c69b7563b202dde2d659187',
        'sv': 'a77447cd26cea39625875642fa40446bfeae411298a677ebab16bb0bce8f77f0',
    },
};
