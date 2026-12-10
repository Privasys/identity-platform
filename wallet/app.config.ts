import { execSync } from 'child_process';

import { ExpoConfig, ConfigContext } from '@expo/config';
import 'dotenv/config';

import pkg from './package.json';

const { version } = pkg;
const STAGE = process.env.STAGE || 'development';
const EXPO_PROJECT_ID =
    process.env.NX_EXPO_PROJECT_ID ??
    process.env.EXPO_PUBLIC_PROJECT_ID ??
    process.env.EAS_BUILD_PROJECT_ID ??
    '482c4a6f-fdc0-44a9-9c3e-477dd2efedbc';

console.log(
    `Building Privasys Wallet version ${version}. Running app.config.ts for stage: ${STAGE}...`
);


process.env.EXPO_PUBLIC_CHALLENGE_SECRET_KEY ??= process.env.CHALLENGE_SECRET_KEY;

/**
 * The demo build: invented data, no network, for screenshots on a simulator
 * (src/services/demo). It has its own name, scheme and bundle id so it can
 * never replace or read a real install, and it must never be a production
 * build: the app refuses to start that way too (services/demo/gate.ts).
 */
const DEMO = process.env.EXPO_PUBLIC_DEMO === '1';
if (DEMO && STAGE === 'production') {
    throw new Error('EXPO_PUBLIC_DEMO=1 on the production stage. Build the demo with the `demo` profile.');
}
if (STAGE === 'demo' && !DEMO) {
    throw new Error('The demo stage needs EXPO_PUBLIC_DEMO=1.');
}

/**
 * Keychain access groups, named here rather than inferred.
 *
 * Keychain items are addressed by `<prefix>.<group>`, where the prefix is the
 * signing team. When the app moved from Bertrand personal Apple account to
 * Privasys Ltd (2026-09-04) that prefix changed to HLW68Z8TMZ,
 * and everything an installed wallet held went out of reach with it: the
 * profile, credentials, the auth store, the sovereign root, KYC records, and
 * the Secure Enclave keys, which are keychain items like any other.
 *
 * Nothing brings that back, and it is not worth trying again. Declaring the old
 * groups alongside the new ones was tried in 1.3.95 and failed at codesign,
 * because Apple will not issue a profile carrying a prefix the signing team no
 * longer owns. Apple Developer Support confirmed on 2026-09-17 that a transfer
 * converts the prefix and the first update after it loses the previous keychain
 * data, and that the old prefix is not re-enabled on request. Accepted as a
 * release decision the same day.
 *
 * What is still load-bearing is that the groups are written out at all. The
 * main target used to declare none and rely on the implicit
 * `<prefix>.<bundle id>`, which is exactly the string a transfer changes, so
 * what the app and its extensions share is stated rather than assumed.
 */

/**
 * Groups shared between the app and its passkey extension. The demo shares none:
 * the shared group is common to every Privasys Wallet install signed by the
 * team, and a demo must never be able to reach a real wallet's keychain.
 */
const SHARED_KEYCHAIN_GROUPS = DEMO ? [] : ['$(AppIdentifierPrefix)org.privasys.shared'];

/** Every use of the camera, in one sentence (see the camera plugins below). */
const CAMERA_USAGE =
    '$(PRODUCT_NAME) uses your camera to scan sign-in QR codes, photograph your ID document and take your profile picture.';

const envConfig = {
    development: {
        name: 'Privasys Wallet Dev',
        scheme: 'privasys-wallet-dev',
        bundle: 'org.privasys.wallet',
        icon: './assets/icon.development.png',
        adaptiveIconBackgroundColor: '#F0F9FF'
    },
    preview: {
        name: 'Privasys Wallet Preview',
        scheme: 'privasys-wallet-preview',
        bundle: 'org.privasys.wallet',
        icon: './assets/icon.preview.png',
        adaptiveIconBackgroundColor: '#F0FFF4'
    },
    demo: {
        name: 'Privasys Wallet Demo',
        scheme: 'privasys-wallet-demo',
        bundle: 'org.privasys.wallet.demo',
        icon: './assets/icon.preview.png',
        adaptiveIconBackgroundColor: '#F0FFF4'
    },
    production: {
        name: 'Privasys Wallet',
        scheme: 'privasys-wallet',
        bundle: 'org.privasys.wallet',
        icon: './assets/icon.production.png',
        adaptiveIconBackgroundColor: '#FFFFFF'
    }
};

const config = envConfig[STAGE as keyof typeof envConfig];

function getCommitHash(): string {
    // In GitHub Actions, the commit the workflow runs for. The release job
    // adds a local commit (the Rust libraries) before building, so HEAD there
    // is a commit that never reaches GitHub.
    if (process.env.GITHUB_SHA) return process.env.GITHUB_SHA;
    if (process.env.EAS_BUILD_GIT_COMMIT_HASH) return process.env.EAS_BUILD_GIT_COMMIT_HASH;
    try {
        return execSync('git rev-parse HEAD', { encoding: 'utf-8' }).trim();
    } catch {
        return '';
    }
}

export default (context: ConfigContext): ExpoConfig => {
    const { config: defaultConfig } = context;
    const finalConfig: ExpoConfig = {
        ...defaultConfig,
        name: config.name,
        description:
            'Privasys Wallet is a digital identity wallet. Connect to services that prove their integrity before you prove yours.',
        slug: 'privasys-wallet',
        owner: 'privasys',
        icon: config.icon,
        version: version,
        splash: {
            image: './assets/splash-blank.png',
            resizeMode: 'contain',
            backgroundColor: '#FFFFFF'
        },
        assetBundlePatterns: ['**/*'],
        userInterfaceStyle: 'light',
        orientation: 'default',
        updates: {
            fallbackToCacheTimeout: 0,
            checkAutomatically: 'WIFI_ONLY',
            url: `https://privasys.id/updates/${EXPO_PROJECT_ID}`
        },
        newArchEnabled: true,
        jsEngine: 'hermes',
        runtimeVersion: { policy: 'appVersion' },
        scheme: config.scheme,
        ios: {
            supportsTablet: true,
            // iPad multitasking: the wallet lays out by the window it is
            // given (hooks/useLargeScreen), so it can share the screen.
            requireFullScreen: false,
            bundleIdentifier: config.bundle,
            infoPlist: {
                ITSAppUsesNonExemptEncryption: false,
                CFBundleAllowMixedLocalizations: true,
                // Shown when reading a passport/ID chip over NFC (KYC flow). The
                // NFC reader-session *entitlement* is added with the device-tested
                // chip-read implementation (it needs an Apple App ID capability).
                NFCReaderUsageDescription:
                    'Privasys reads your ID document chip to verify your identity. The data stays on your device.',
                // REQUIRED for reading the passport/ID (eMRTD) chip: iOS only lets
                // the app SELECT these ISO-7816 application IDs. Without this the
                // chip is never detected even with a correct BAC key.
                'com.apple.developer.nfc.readersession.iso7816.select-identifiers': [
                    'A0000002471001', // eMRTD LDS1 (ICAO 9303 passport application)
                    'A0000002472001', // eMRTD LDS2
                ],
                // A manual CFBundleURLTypes REPLACES the one Expo generates
                // from the top-level `scheme` — it does not merge. Without
                // the app scheme listed here, privasys-wallet:// has NO
                // handler in the built app and every same-device handoff
                // (auth SDK 'Open in Privasys Wallet', the IdP /device
                // page) dies with Safari's "address is invalid". Regressed
                // 2026-04-17 when the Google entry was added.
                CFBundleURLTypes: [
                    { CFBundleURLSchemes: [config.scheme] },
                    // Google OAuth requires the reversed client ID as a
                    // registered URL scheme so iOS can route the redirect
                    // back to the app after authentication.
                    ...(process.env.EXPO_PUBLIC_OAUTH_GOOGLE_CLIENT_ID_IOS
                        ? [{
                            CFBundleURLSchemes: [
                                `com.googleusercontent.apps.${process.env.EXPO_PUBLIC_OAUTH_GOOGLE_CLIENT_ID_IOS.replace('.apps.googleusercontent.com', '')}`
                            ]
                        }]
                        : [])
                ]
            },
            config: { usesNonExemptEncryption: false },
            // The demo answers no privasys.id link and offers no passkeys.
            associatedDomains: DEMO ? [] : ['applinks:privasys.id', 'webcredentials:privasys.id'],
            // NFC tag reading for the eMRTD (passport/ID chip) KYC flow. Requires
            // the matching capability enabled on the org.privasys.wallet App ID.
            entitlements: {
                'com.apple.developer.nfc.readersession.formats': ['TAG'],
                // This target declared none before, relying on the implicit
                // default group `<prefix>.<bundle id>`. The first entry is the
                // default for new writes, so the app's own group leads.
                'keychain-access-groups': [
                    `$(AppIdentifierPrefix)${config.bundle}`,
                    ...SHARED_KEYCHAIN_GROUPS,
                ]
            }
        },
        android: {
            // Submission to Google Play requires a unique package name.
            package: config.bundle,
            adaptiveIcon: {
                foregroundImage: config.icon,
                backgroundColor: config.adaptiveIconBackgroundColor
            },
            // predictiveBackGestureEnabled: true
            // Firebase knows the real package only, and the demo receives no
            // pushes; nor does it claim privasys.id links.
            googleServicesFile: DEMO ? undefined : './fixtures/org.privasys.wallet.google-services.json',
            intentFilters: DEMO ? [] : [
                {
                    action: 'VIEW',
                    autoVerify: true,
                    data: [{ scheme: 'https', host: '*.privasys.id', pathPrefix: '/scp' }],
                    category: ['BROWSABLE', 'DEFAULT']
                },
                // The sign-in QR of the auth SDK: https://privasys.id/scp on
                // privasys.id itself. The wildcard above never covers the bare
                // domain on Android, so a QR scanned with the phone's camera
                // opened the browser instead of the wallet (2026-12-01).
                {
                    action: 'VIEW',
                    autoVerify: true,
                    data: [{ scheme: 'https', host: 'privasys.id', pathPrefix: '/scp' }],
                    category: ['BROWSABLE', 'DEFAULT']
                },
                // The account-deletion page's hand-over (routes/account/delete/
                // confirm). On privasys.id itself, which the wildcard above
                // does not cover.
                {
                    action: 'VIEW',
                    autoVerify: true,
                    data: [{ scheme: 'https', host: 'privasys.id', pathPrefix: '/account/delete/confirm' }],
                    category: ['BROWSABLE', 'DEFAULT']
                }
            ]
        },
        web: { favicon: config.icon, output: 'static', bundler: 'metro' },
        extra: {
            STAGE,
            CODE_VERSION: version,
            BUILD_ID: process.env.EAS_BUILD_ID ?? '-',
            BUILD_NUMBER:
                process.env.EAS_BUILD_IOS_BUILD_NUMBER ??
                process.env.EAS_BUILD_ANDROID_VERSION_CODE ??
                '0',
            COMMIT_HASH: getCommitHash(),
            eas: {
                projectId: EXPO_PROJECT_ID,
                build: {
                    experimental: {
                        ios: {
                            // No extension in the demo: it shares the
                            // keychain group a demo must not hold.
                            appExtensions: DEMO ? [] : [
                                {
                                    targetName: 'PasskeyProvider',
                                    bundleIdentifier: `${config.bundle}.PasskeyProvider`,
                                    entitlements: {
                                        'com.apple.developer.authentication-services.autofill-credential-provider': true,
                                        'keychain-access-groups': SHARED_KEYCHAIN_GROUPS,
                                        'com.apple.developer.associated-domains': [
                                            'webcredentials:privasys.id'
                                        ]
                                    }
                                }
                            ]
                        }
                    }
                }
            }
        },
        plugins: [
            [
                'expo-secure-store',
                {
                    // Backup rules come from ./plugins/android-backup-rules,
                    // which keeps these and adds the profile backup file.
                    configureAndroidBackup: false,
                    faceIDPermission:
                        '$(PRODUCT_NAME) uses your biometrics to validate your connection requests.'
                }
            ],
            [
                'expo-build-properties',
                {
                    android: {
                        // Android 10 at least: from Android 10 the platform
                        // speaks TLS 1.3, which privasys.id and the platform's
                        // other fronts require. React Native's default (24,
                        // Android 7) left phones on Android 7 to 9 unable to
                        // reach privasys.id (decided 2026-12-10).
                        minSdkVersion: 29,
                        compileSdkVersion: 36,
                        targetSdkVersion: 36,
                        buildToolsVersion: '36.1.0',
                        kotlinVersion: '2.1.20',
                        // R8. Play Console flags an unoptimised release build,
                        // and this is the flag it is asking about:
                        // developer.android.com/topic/performance/app-optimization/enable-app-optimization
                        //
                        // `shrinkResources` is deliberately NOT enabled with it.
                        // That is a separate, more aggressive pass over
                        // resources for a much smaller saving, and it strips
                        // anything referenced only by name. Clear the Play
                        // warning first, then consider it on its own.
                        enableMinifyInReleaseBuilds: true,
                        // Everything R8 cannot see. Each of these fails at
                        // RUNTIME, not at build time, so a green CI build says
                        // nothing about whether they are right.
                        extraProguardRules: [
                            '# --- JNI bridge to the Rust RA-TLS client ---',
                            '# The native symbol is the mangled CLASS + METHOD name, so renaming',
                            '# either gives an UnsatisfiedLinkError on the first attestation, which',
                            '# is every single sign-in. The bundled proguard-android.txt already',
                            '# keeps classes with native methods; this states it outright rather',
                            '# than depending on a file we do not own staying that way.',
                            '-keep class org.privasys.nativeratls.NativeRaTlsBridge { *; }',
                            '-keepclasseswithmembernames class * { native <methods>; }',
                            '',
                            '# --- Passport and eID reading ---',
                            '# JMRTD and SCUBA resolve card services and codecs by name, and',
                            '# BouncyCastle registers its algorithms reflectively through the JCA',
                            '# provider. R8 sees no reference to any of it and strips it, and the',
                            '# failure only appears when someone holds a real document to a real',
                            '# phone, which no build can reproduce.',
                            '-keep class org.jmrtd.** { *; }',
                            '-keep class net.sf.scuba.** { *; }',
                            '-keep class org.bouncycastle.** { *; }',
                            '-dontwarn org.jmrtd.**',
                            '-dontwarn net.sf.scuba.**',
                            '-dontwarn org.bouncycastle.**',
                            '-dontwarn javax.naming.**'
                        ].join('\n'),
                        // The processor types the native code is built for: those
                        // the RA-TLS library ships (arm64-v8a for phones, x86_64
                        // for emulators and Chromebooks). A 32-bit phone could
                        // install the others but never attest, and each type is a
                        // full native build. The screenshot workflow builds the
                        // emulator's alone (WALLET_ANDROID_ABIS).
                        buildArchs: (process.env.WALLET_ANDROID_ABIS || 'arm64-v8a,x86_64').split(','),
                    },
                    ios: {
                        deploymentTarget: '16.0',
                        // Compiled C++ is reused between CI builds (the workflows
                        // keep ccache's directory); without ccache installed
                        // nothing changes. The demo only: React Native points
                        // every target's compiler at $(REACT_NATIVE_PATH), which
                        // the app's extensions do not define, so the store
                        // build's archive fails with it (1.4.60).
                        ccacheEnabled: DEMO,
                    }
                }
            ],
            // Both plugins write NSCameraUsageDescription, so they carry the
            // same sentence; whichever runs last wins, and it must say every
            // use. The picker never records video, so no microphone.
            [
                'expo-camera',
                {
                    cameraPermission: CAMERA_USAGE,
                    recordAudioAndroid: false
                }
            ],
            [
                'expo-image-picker',
                {
                    cameraPermission: CAMERA_USAGE,
                    photosPermission: '$(PRODUCT_NAME) lets you choose a photo from your library as your profile picture.',
                    microphonePermission: false
                }
            ],
            ['expo-router', { root: './src/routes' }],
            ['expo-navigation-bar', { barStyle: 'dark-content', visibility: 'visible' }],
            'expo-localization',
            'expo-asset',
            'expo-font',
            'expo-image',
            'expo-web-browser',
            [
                'expo-notifications',
                // Background remote notifications: a silent push from privasys.id
                // clears a notification answered on the holder's other phone.
                { icon: './assets/notification-icon.png', color: '#B21D36', enableBackgroundRemoteNotifications: true },
            ],
            // The passkey extension, with the shared keychain group; the demo
            // carries none.
            DEMO ? 'noop' : './modules/passkey-provider/app.plugin',
            './modules/app-attest/app.plugin',
            './plugins/swift-concurrency-fix',
            './plugins/ios-scene-lifecycle',
            './plugins/ios-script-phase-always-runs',
            './plugins/disable-lint-vital',
            './plugins/android-fold-continuity',
            './plugins/android-optional-portrait',
            './plugins/android-backup-rules'
        ].filter((p) => p !== 'noop') as ExpoConfig['plugins'],
        experiments: { typedRoutes: true, reactCompiler: true, buildCacheProvider: 'eas' }
    };

    return finalConfig;
};
