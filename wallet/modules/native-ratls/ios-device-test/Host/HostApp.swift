// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

import SwiftUI

/// The app the key store tests run in, so they can use the Keychain.
@main
struct KeyStoreHostApp: App {
    var body: some Scene {
        WindowGroup { Text("Key store tests") }
    }
}
