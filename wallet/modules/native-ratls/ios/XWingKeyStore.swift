// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

import Foundation
import NativeRaTlsC
import Security

/// Short-lived X-Wing private keys that must outlive the process (the push
/// keys of the HPKE design), kept in the Keychain: this device only
/// (`AfterFirstUnlockThisDeviceOnly`, so a push can be opened in the
/// background), never synchronised and never in a backup. The key itself is
/// handled here and in the Rust library only: JavaScript never receives it.
///
/// The crypto call passes through `afterCall`: a persisted new key is stored
/// and its `store_sk` stripped, a forgotten or swept key is deleted, and the
/// library's `xwing_key_restore` can't be called from JavaScript (`refused`).
/// `restoreAll` gives every unexpired stored key back to the library at start-up.
enum XWingKeyStore {
    private static let service = "org.privasys.wallet.xwing-keys"

    static func call(_ request: String) -> String {
        let result = request.withCString { ratls_crypto($0) }
        guard let result else { return "{\"error\":\"FFI returned null\"}" }
        let json = String(cString: result)
        ratls_free_string(result)
        return json
    }

    /// The request's op, or nil.
    private static func op(of request: String) -> String? {
        guard let data = request.data(using: .utf8),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { return nil }
        return obj["op"] as? String
    }

    /// Ops only this glue may send to the library.
    static func refused(_ request: String) -> String? {
        op(of: request) == "xwing_key_restore" ? "{\"error\":\"xwing_key_restore is not available here\"}" : nil
    }

    static func afterCall(request: String, response: String) -> String {
        guard let data = response.data(using: .utf8),
              var top = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              var ok = top["ok"] as? [String: Any] else { return response }
        switch op(of: request) {
        case "xwing_key_new":
            guard let sk = ok["store_sk"] as? String else { return response }
            ok.removeValue(forKey: "store_sk")
            let handle = ok["handle"] as? String ?? ""
            let expiresAt = (ok["expires_at"] as? NSNumber)?.uint64Value ?? 0
            if !save(handle: handle, sk: sk, expiresAt: expiresAt) {
                _ = call("{\"op\":\"xwing_key_forget\",\"handle\":\"\(handle)\"}")
                return "{\"error\":\"the key could not be kept on this device\"}"
            }
        case "xwing_key_forget":
            if let req = try? JSONSerialization.jsonObject(with: Data(request.utf8)) as? [String: Any],
               let handle = req["handle"] as? String {
                delete(handle: handle)
            }
        case "xwing_key_sweep":
            for handle in ok["removed"] as? [String] ?? [] { delete(handle: handle) }
            deleteExpired()
        default:
            return response
        }
        top["ok"] = ok
        guard let out = try? JSONSerialization.data(withJSONObject: top),
              let s = String(data: out, encoding: .utf8) else { return "{\"error\":\"encoding\"}" }
        return s
    }

    /// Give every unexpired stored key back to the library; delete the rest.
    /// Returns how many were restored.
    static func restoreAll() -> Int {
        var restored = 0
        let now = UInt64(Date().timeIntervalSince1970)
        for (handle, sk, expiresAt) in all() {
            if expiresAt <= now { delete(handle: handle); continue }
            let req: [String: Any] = ["op": "xwing_key_restore", "handle": handle, "sk": sk, "expires_at": expiresAt]
            guard let body = try? JSONSerialization.data(withJSONObject: req),
                  let s = String(data: body, encoding: .utf8) else { continue }
            if call(s).hasPrefix("{\"ok\"") { restored += 1 } else { delete(handle: handle) }
        }
        return restored
    }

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
