// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

import Foundation
import NativeRaTlsC
import Security

/// The credential store's AES-256-GCM key (verifier credentials, F5), kept in
/// the Keychain for this device only (`WhenUnlockedThisDeviceOnly`), never
/// synchronised and never in a backup. It goes from the Keychain to the
/// library's glue-only entry (`ratls_crypto_keystore`) and nowhere else:
/// JavaScript seals and opens by alias through `ratls_crypto` and never holds
/// the key, nor any keystore answer.
///
/// `open` tells three states apart, and only the last one wipes anything:
/// - a key loaded, or put back from the Keychain: "ready";
/// - no key stored yet (errSecItemNotFound): a new one, "new";
/// - the phone locked or the Keychain not answering: an error with kind
///   "key_unavailable", nothing touched (the caller retries later);
/// - the item this file stored no longer holds a key (corrupt): "reset", a new
///   key made once, and the caller discards the store's files and holder keys.
enum CredentialStoreKey {
    /// The library alias JavaScript seals and opens with.
    static let alias = "privasys.credential-store"
    private static let service = "org.privasys.wallet.credential-store"
    private static let account = "store-key"

    private static func keystore(_ request: [String: Any]) -> [String: Any]? {
        guard let data = try? JSONSerialization.data(withJSONObject: request),
              let req = String(data: data, encoding: .utf8) else { return nil }
        let out = req.withCString { ratls_crypto_keystore($0) }
        guard let out else { return nil }
        let json = String(cString: out)
        ratls_free_string(out)
        guard let obj = try? JSONSerialization.jsonObject(with: Data(json.utf8)) as? [String: Any] else { return nil }
        return obj["ok"] as? [String: Any]
    }

    private static func query() -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrSynchronizable as String: false,
        ]
    }

    private static func answer(_ state: String) -> String { "{\"ok\":{\"state\":\"\(state)\"}}" }
    private static let unavailable = "{\"error\":\"the credential store key is not available now\",\"kind\":\"key_unavailable\"}"

    /// Make a new key, store it, load it. Nil on failure (nothing is left loaded).
    private static func makeNew() -> Bool {
        _ = keystore(["op": "aes256gcm_key_delete", "alias": alias])
        guard let ok = keystore(["op": "aes256gcm_key_new", "alias": alias]),
              let hex = ok["store_key"] as? String else { return false }
        var add = query()
        add[kSecValueData as String] = Data(hex.utf8)
        add[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        SecItemDelete(query() as CFDictionary)
        if SecItemAdd(add as CFDictionary, nil) != errSecSuccess {
            _ = keystore(["op": "aes256gcm_key_delete", "alias": alias])
            return false
        }
        return true
    }

    /// Load the store key into the library (see the type's comment).
    static func open() -> String {
        var q = query()
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        let status = SecItemCopyMatching(q as CFDictionary, &item)
        switch status {
        case errSecSuccess:
            guard let data = item as? Data, let hex = String(data: data, encoding: .utf8),
                  hex.count == 64, hex.allSatisfy({ $0.isHexDigit }) else {
                // The item is ours and holds no key: corrupt.
                return makeNew() ? answer("reset") : unavailable
            }
            if keystore(["op": "aes256gcm_key_restore", "alias": alias, "key": hex]) != nil { return answer("ready") }
            // Refused: the library holds the alias already (JavaScript restarted, the process did not).
            return answer("ready")
        case errSecItemNotFound:
            return makeNew() ? answer("new") : unavailable
        default:
            // Locked (errSecInteractionNotAllowed) or anything else: touch nothing.
            return unavailable
        }
    }

    /// Delete the store key everywhere (wiping the wallet).
    static func delete() -> String {
        _ = keystore(["op": "aes256gcm_key_delete", "alias": alias])
        let status = SecItemDelete(query() as CFDictionary)
        return status == errSecSuccess || status == errSecItemNotFound ? "{\"ok\":{\"deleted\":true}}" : unavailable
    }
}
