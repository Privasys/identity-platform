// swift-tools-version:5.9
// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

// The X-Wing key store (../ios/XWingKeyStore.swift) against the real library
// and the real Keychain, on the iOS simulator: a key kept on the device must
// come back after the library has lost it, and still open what was sealed to
// it. Not part of the app. Run it as the wallet's CI does:
//
//   cp ../ios/XWingKeyStore.swift Sources/KeyStoreGlue/
//   (the ra-tls-clients iOS release unpacked in ../ios/lib)
//   xcodebuild -list   (the scheme's name differs between Xcode versions)
//   xcodebuild test -scheme <scheme> -destination 'platform=iOS Simulator,id=<id>'

import PackageDescription

let lib = Context.packageDirectory + "/../ios/lib"

let package = Package(
    name: "KeyStoreDeviceTest",
    platforms: [.iOS(.v16)],
    // The product gives xcodebuild a scheme that runs the tests.
    products: [.library(name: "KeyStoreGlue", targets: ["KeyStoreGlue"])],
    targets: [
        // The library's C header, linked against its simulator build.
        .systemLibrary(name: "NativeRaTlsC", path: "Sources/NativeRaTlsC"),
        .target(
            name: "KeyStoreGlue",
            dependencies: ["NativeRaTlsC"],
            path: "Sources/KeyStoreGlue",
            linkerSettings: [
                .unsafeFlags(["-L", lib]),
                .linkedLibrary("c++"),
                .linkedFramework("Security"),
                .linkedFramework("SystemConfiguration"),
            ]
        ),
        .testTarget(
            name: "KeyStoreGlueTests",
            dependencies: ["KeyStoreGlue", "NativeRaTlsC"],
            path: "Tests/KeyStoreGlueTests"
        ),
    ]
)
