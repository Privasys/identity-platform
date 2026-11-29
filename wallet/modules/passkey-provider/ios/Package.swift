// swift-tools-version:5.9
// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

// The synced passkey derivation as a package of its own, so `swift test` on
// macOS checks it against the vector the wallet's JavaScript and the Android
// provider are checked against. The extension itself is built from the same
// source file by app.plugin.js; this package is not part of the app.

import PackageDescription

let package = Package(
    name: "SyncedPasskeyDerivation",
    platforms: [.macOS(.v13), .iOS(.v16)],
    targets: [
        .target(name: "SyncedPasskeyDerivation", path: "Derivation"),
        .testTarget(
            name: "SyncedPasskeyDerivationTests",
            dependencies: ["SyncedPasskeyDerivation"],
            path: "DerivationTests"
        ),
    ]
)
