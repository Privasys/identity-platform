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
    version: '54095afce4ce65d5',
    digests: {
        'bg': '856a10e48e34916a263bb3c75e11a60faca6acbc63461ada5d37a48105aef2f2',
        'cs': 'be7e76d0b0f6c4fd7fe122d1dc6485eb6ed7c2dbb95ab5440dd8737accd9401e',
        'cy': '543f10aa8ea4cafda6c24f42efcae9c60b08a8fbdf19d4b4dc0df1b26eb94804',
        'da': 'f7172e608372815b66d8fc03f2ee8ba8ba424adfd12d3d73f7872207cc131099',
        'de': '7ff56d625218662e5ebe365016513353c24786cc38421d4bea04cf545080de3f',
        'el': '31c0cd0fc1784544347ddcffb95a272290ff27372f11b8a75b24f20911cc818f',
        'es': '1ee2389cd7273e1acdd15fb30026db6dba2e0d256759c9a3bae5a235e1462648',
        'et': '8aab94fd068635ae81b5d93bac4189d20f01657200735801fa1f5a6da7ddf9f4',
        'fi': '25bf9b6258687c0c8c943e91a14c47732bd46142d7c2a06bf884874532aa2195',
        'fr': '3b1b4f45ecd2272321ab20b64eb437b509231d3c274a1e9862db33c7c1d0af44',
        'ga': 'd02a928ad937ff921e8a81bd820908f346306bc66b97547478c4fd2089ca0d42',
        'hr': 'c9af0d9757b8e2d387a68a7c867e63ddb73c29534dfa84037492b0a46d7a333c',
        'hu': '158dd25fd907e64be8fa97c9b4b54ea21525c4cf310cfbcffc540f0a4387eafe',
        'it': '3761e0dce9522d8e568ca1bac3e2229074574403035f2012c8456b8f705c930d',
        'lt': '75f2f5c348ed2fd704fb3f00881519b20f897fc00effea1a7c51cbedc4134b3c',
        'lv': '3c46a185da76627b06ed0f0ea6275866cebe2845dfc2285140d9e2149d1934c1',
        'mt': 'babee901086a4bedb41ae925d4a549a7a5d3c04bafebc7ce0eaf50ecfbab292e',
        'nl': 'f94165a4b2bf1d9ce776c32c0dce2e76cfede020e555890c2446b8bb119f5bb9',
        'pl': 'c09350f60e74cd89d3100420a6f152c01e69eb5ea111faac5b83f4f44ffdab60',
        'pt': '52d81b38e13252dffa341f94b7c55440fbc288b3ed5465107325a5212246f170',
        'ro': 'b05a4c8868183c9e62b0b7fad657d4bbb0d9d5aaed2bdfbfa6866d8dbf066ad4',
        'sk': '47bbd902e8c99acc64f73bcf2c117656732111ee55c222b14e6e35accc19dab9',
        'sl': '0a26e646d1c76b736fb84c960ce2ecfdaab53040d57019f24d5d97464a93c922',
        'sv': 'a2b693702efb0c8a467537ca529aec56532767a13be8ef53ad4a12726af9dd77',
    },
};
