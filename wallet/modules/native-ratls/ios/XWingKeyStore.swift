// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

import Foundation
import NativeRaTlsC
import Security

/// Short-lived X-Wing private keys that must outlive the process (the push
/// keys of the HPKE design), kept in the Keychain: this device only
/// (`AfterFirstUnlockThisDeviceOnly`, so a push can be opened in the
/// background), never synchronised and never in a backup.
///
/// The library decides what reaches JavaScript, not this file: the app's
/// entry (`ratls_crypto`) never returns or takes a private key, whatever the
/// request says, and persisted keys come only from the glue's own entry
/// (`ratls_crypto_keystore`), which JavaScript can't call. This file never
/// reads JavaScript's request: it reads only the library's answers.
enum XWingKeyStore {
    private static let service = "org.privasys.wallet.xwing-keys"

    private static func ffi(_ fn: (UnsafePointer<CChar>) -> UnsafeMutablePointer<CChar>?, _ request: String) -> String {
        let result = request.withCString { fn($0) }
        guard let result else { return "{\"error\":\"FFI returned null\"}" }
        let json = String(cString: result)
        ratls_free_string(result)
        return json
    }

    /// The library's answer's `ok` object, or nil.
    private static func ok(_ response: String) -> [String: Any]? {
        guard let obj = try? JSONSerialization.jsonObject(with: Data(response.utf8)) as? [String: Any] else { return nil }
        return obj["ok"] as? [String: Any]
    }

    private static func json(_ obj: [String: Any]) -> String? {
        guard let data = try? JSONSerialization.data(withJSONObject: obj) else { return nil }
        return String(data: data, encoding: .utf8)
    }

    /// The app's crypto call. JavaScript's request goes to the library
    /// unread; afterwards the stored copy of a key the library says it forgot
    /// or swept is deleted.
    static func crypto(_ request: String) -> String {
        let response = ffi({ ratls_crypto($0) }, request)
        if let ok = ok(response) {
            if ok["forgotten"] != nil, let handle = ok["handle"] as? String { delete(handle: handle) }
            if let removed = ok["removed"] as? [String] {
                for handle in removed { delete(handle: handle) }
                deleteExpired()
            }
        }
        return response
    }

    /// A new key kept on this device for `ttl` seconds (at most a day): its
    /// handle, public key and expiry, as JSON. The private key goes from the
    /// library to the Keychain, never to JavaScript.
    static func newPersisted(ttl: Int) -> String {
        guard ttl > 0, let req = json(["op": "xwing_key_new_persisted", "ttl_s": ttl]) else {
            return "{\"error\":\"ttl must be positive\"}"
        }
        let response = ffi({ ratls_crypto_keystore($0) }, req)
        guard let ok = ok(response),
              let handle = ok["handle"] as? String,
              let pk = ok["pk"] as? String,
              let expiresAt = (ok["expires_at"] as? NSNumber)?.uint64Value,
              let sk = ok["store_sk"] as? String else { return response.contains("\"error\"") ? response : "{\"error\":\"no key\"}" }
        if !save(handle: handle, sk: sk, expiresAt: expiresAt) {
            _ = ffi({ ratls_crypto($0) }, "{\"op\":\"xwing_key_forget\",\"handle\":\"\(handle)\"}")
            return "{\"error\":\"the key could not be kept on this device\"}"
        }
        return json(["ok": ["handle": handle, "pk": pk, "expires_at": expiresAt]]) ?? "{\"error\":\"encoding\"}"
    }

    /// Give every stored key back to the library and delete the expired ones.
    /// Returns how many were restored.
    ///
    /// A refused restore deletes nothing: the library refuses a key it still
    /// holds, which happens when JavaScript restarts and the process does not
    /// (an over-the-air update), and deleting there would lose the key at the
    /// next restart. A stored copy the library can't use stays until its
    /// expiry, at most a day; one claiming to live longer than a day is not
    /// ours and is deleted.
    static func restoreAll() -> Int {
        var restored = 0
        let now = UInt64(Date().timeIntervalSince1970)
        for (handle, sk, expiresAt) in all() {
            if expiresAt <= now || expiresAt > now + maxTtl { delete(handle: handle); continue }
            guard let req = json(["op": "xwing_key_restore", "handle": handle, "sk": sk, "expires_at": expiresAt]) else { continue }
            if ok(ffi({ ratls_crypto_keystore($0) }, req)) != nil { restored += 1 }
        }
        return restored
    }

    /// The longest a key may live (the library's own bound): one day.
    private static let maxTtl: UInt64 = 86_400

    /// Every query, add and delete names this service and sets
    /// kSecAttrSynchronizable to false explicitly: nothing here is ever in iCloud.
    private static func base(_ handle: String) -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword,
         kSecAttrService as String: service,
         kSecAttrAccount as String: handle,
         kSecAttrSynchronizable as String: kCFBooleanFalse as Any]
    }

    private static func save(handle: String, sk: String, expiresAt: UInt64) -> Bool {
        guard !handle.isEmpty,
              let value = try? JSONSerialization.data(withJSONObject: ["sk": sk, "expires_at": expiresAt]) else { return false }
        delete(handle: handle)
        var q = base(handle)
        q[kSecValueData as String] = value
        q[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        return SecItemAdd(q as CFDictionary, nil) == errSecSuccess
    }

    private static func delete(handle: String) {
        SecItemDelete(base(handle) as CFDictionary)
    }

    private static func all() -> [(String, String, UInt64)] {
        let q: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
                                kSecAttrService as String: service,
                                kSecAttrSynchronizable as String: kCFBooleanFalse as Any,
                                kSecReturnAttributes as String: true,
                                kSecReturnData as String: true,
                                kSecMatchLimit as String: kSecMatchLimitAll]
        var out: CFTypeRef?
        guard SecItemCopyMatching(q as CFDictionary, &out) == errSecSuccess,
              let items = out as? [[String: Any]] else { return [] }
        return items.compactMap { item in
            guard let handle = item[kSecAttrAccount as String] as? String,
                  let data = item[kSecValueData as String] as? Data,
                  let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                  let sk = obj["sk"] as? String,
                  let exp = (obj["expires_at"] as? NSNumber)?.uint64Value else { return nil }
            return (handle, sk, exp)
        }
    }

    private static func deleteExpired() {
        let now = UInt64(Date().timeIntervalSince1970)
        for (handle, _, expiresAt) in all() where expiresAt <= now { delete(handle: handle) }
    }
}
