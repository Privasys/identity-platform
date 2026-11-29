// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

// The website passkey store of an iPhone or iPad. This one file is compiled
// into two targets: the NativeKeys pod (the wallet's JavaScript reaches it
// through NativeKeysModule) and the PasskeyProvider app extension, which
// cannot link the app's modules; modules/passkey-provider/app.plugin.js
// copies it into the extension at prebuild. Foundation and Security only, so
// it builds in both.

import Foundation
import Security

/// One website passkey this device holds, in the shape both platforms store.
///
/// credentialId and userHandle are unpadded base64url. keyRef is the
/// application tag of a local passkey's Secure Enclave key and is empty for a
/// synced one, whose key is derived each time it signs. createdAt is in
/// milliseconds.
struct PasskeyRecord {
    static let kindLocal = "local"
    static let kindSynced = "synced"

    let rpId: String
    let credentialId: String
    let kind: String
    let keyRef: String
    let userHandle: String
    let userName: String
    let createdAt: Int64

    init(rpId: String, credentialId: Data, kind: String, keyRef: String, userHandle: Data, userName: String, createdAt: Int64) {
        self.rpId = rpId
        self.credentialId = PasskeyStore.base64urlEncode(credentialId)
        self.kind = kind
        self.keyRef = keyRef
        self.userHandle = PasskeyStore.base64urlEncode(userHandle)
        self.userName = userName
        self.createdAt = createdAt
    }

    /// A record from its stored JSON, or nil when the JSON is not a usable record.
    init?(json: [String: Any]) {
        guard let rpId = json["rpId"] as? String, !rpId.isEmpty,
              let credentialId = json["credentialId"] as? String,
              let id = PasskeyStore.base64urlDecode(credentialId), !id.isEmpty,
              PasskeyStore.base64urlEncode(id) == credentialId,
              let kind = json["kind"] as? String,
              kind == PasskeyRecord.kindLocal || kind == PasskeyRecord.kindSynced
        else { return nil }
        let keyRef = json["keyRef"] as? String ?? ""
        // A local passkey without its key could never sign.
        if kind == PasskeyRecord.kindLocal && keyRef.isEmpty { return nil }
        self.rpId = rpId
        self.credentialId = credentialId
        self.kind = kind
        self.keyRef = keyRef
        self.userHandle = json["userHandle"] as? String ?? ""
        self.userName = json["userName"] as? String ?? ""
        self.createdAt = (json["createdAt"] as? NSNumber)?.int64Value ?? 0
    }

    var json: [String: Any] {
        [
            "rpId": rpId,
            "credentialId": credentialId,
            "kind": kind,
            "keyRef": keyRef,
            "userHandle": userHandle,
            "userName": userName,
            "createdAt": createdAt,
        ]
    }

    var accountKey: String { PasskeyStore.accountKey(rpId: rpId, credentialId: credentialId) }

    var credentialIdData: Data { PasskeyStore.base64urlDecode(credentialId) ?? Data() }

    var userHandleData: Data { PasskeyStore.base64urlDecode(userHandle) ?? Data() }
}

/// The website passkey records and the passkey root, in the keychain group
/// the app shares with the extension.
///
/// One generic password item per passkey: service [service], account
/// [accountKey] ("rpId:credentialId", the id in unpadded base64url), data the
/// record's JSON. Android keeps the same records under the same account key.
enum PasskeyStore {
    /// The group both targets are entitled to, as
    /// `$(AppIdentifierPrefix)org.privasys.shared`.
    static let keychainGroupSuffix = "org.privasys.shared"

    /// The group as the keychain names it, with the team prefix. The prefix is
    /// read back from an item this target writes to its default group, so the
    /// same code works in the app and in the extension without a build
    /// setting. Without it (no keychain at all) the bare suffix is used, and
    /// every call then fails with the keychain's own status.
    static let keychainGroup: String = teamPrefix().map { "\($0).\(keychainGroupSuffix)" } ?? keychainGroupSuffix

    private static func teamPrefix() -> String? {
        let probe: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "org.privasys.wallet.team-prefix",
            kSecAttrAccount as String: "probe",
            kSecReturnAttributes as String: true,
        ]
        var item: CFTypeRef?
        var status = SecItemCopyMatching(probe as CFDictionary, &item)
        if status == errSecItemNotFound {
            var add = probe
            add[kSecValueData as String] = Data()
            add[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
            status = SecItemAdd(add as CFDictionary, &item)
        }
        guard status == errSecSuccess,
              let attributes = item as? [String: Any],
              let group = attributes[kSecAttrAccessGroup as String] as? String,
              let dot = group.firstIndex(of: ".")
        else { return nil }
        return String(group[..<dot])
    }
    static let service = "org.privasys.wallet.passkeys"
    static let rootService = "org.privasys.wallet.passkey-root"
    static let rootAccount = "root"

    static func accountKey(rpId: String, credentialId: String) -> String {
        "\(rpId):\(credentialId)"
    }

    /// The store before this one: its records under another service, each
    /// naming its local passkey's Secure Enclave key as "keyTag". Nothing reads
    /// them, so the first use of the store in a process deletes them and the
    /// keys they name. Nothing is left to delete after that.
    private static let legacyService = "org.privasys.wallet.credentials"

    /// Evaluated once per process, on the first query (a static let is lazy and thread-safe).
    private static let legacyPurged: Void = {
        // No access group: the old items are found in whichever group they are in.
        let records: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: legacyService,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitAll,
        ]
        var items: CFTypeRef?
        if SecItemCopyMatching(records as CFDictionary, &items) == errSecSuccess, let found = items as? [Data] {
            for data in found {
                guard let json = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
                      let keyTag = json["keyTag"] as? String, !keyTag.isEmpty,
                      let tag = keyTag.data(using: .utf8) else { continue }
                let keyQuery: [String: Any] = [
                    kSecClass as String: kSecClassKey,
                    kSecAttrApplicationTag as String: tag,
                    kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
                ]
                SecItemDelete(keyQuery as CFDictionary)
            }
        }
        let all: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: legacyService,
        ]
        SecItemDelete(all as CFDictionary)
    }()

    private static func baseQuery(account: String? = nil) -> [String: Any] {
        _ = legacyPurged
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccessGroup as String: keychainGroup,
        ]
        if let account { query[kSecAttrAccount as String] = account }
        return query
    }

    private static func decode(_ data: Data) -> PasskeyRecord? {
        guard let json = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else { return nil }
        return PasskeyRecord(json: json)
    }

    /// Every usable record. An item whose account does not match its record is skipped.
    static func list() -> [PasskeyRecord] {
        var query = baseQuery()
        query[kSecReturnAttributes as String] = true
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitAll
        var items: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &items) == errSecSuccess,
              let found = items as? [[String: Any]] else { return [] }
        return found.compactMap { item -> PasskeyRecord? in
            guard let account = item[kSecAttrAccount as String] as? String,
                  let data = item[kSecValueData as String] as? Data,
                  let record = decode(data), record.accountKey == account
            else { return nil }
            return record
        }
    }

    static func get(rpId: String, credentialId: Data) -> PasskeyRecord? {
        var query = baseQuery(account: accountKey(rpId: rpId, credentialId: base64urlEncode(credentialId)))
        query[kSecReturnData as String] = true
        var item: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess,
              let data = item as? Data else { return nil }
        return decode(data)
    }

    static func contains(rpId: String, credentialId: Data) -> Bool {
        let query = baseQuery(account: accountKey(rpId: rpId, credentialId: base64urlEncode(credentialId)))
        return SecItemCopyMatching(query as CFDictionary, nil) == errSecSuccess
    }

    /// Writes the record, replacing one with the same account. False when the keychain refused.
    @discardableResult
    static func save(_ record: PasskeyRecord) -> Bool {
        guard let data = try? JSONSerialization.data(withJSONObject: record.json) else { return false }
        let match = baseQuery(account: record.accountKey)
        let status = SecItemUpdate(match as CFDictionary, [kSecValueData as String: data] as CFDictionary)
        if status == errSecSuccess { return true }
        guard status == errSecItemNotFound else { return false }
        var add = match
        add[kSecValueData as String] = data
        return SecItemAdd(add as CFDictionary, nil) == errSecSuccess
    }

    /// Forgets one passkey and, for a local one, its Secure Enclave key. Returns the record it removed.
    @discardableResult
    static func delete(rpId: String, credentialId: Data) -> PasskeyRecord? {
        let record = get(rpId: rpId, credentialId: credentialId)
        // The extension makes the key without naming a group, and its only
        // group is the shared one, so a search by tag finds it from either target.
        if let keyRef = record?.keyRef, !keyRef.isEmpty, let tag = keyRef.data(using: .utf8) {
            let keyQuery: [String: Any] = [
                kSecClass as String: kSecClassKey,
                kSecAttrApplicationTag as String: tag,
                kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            ]
            SecItemDelete(keyQuery as CFDictionary)
        }
        let query = baseQuery(account: accountKey(rpId: rpId, credentialId: base64urlEncode(credentialId)))
        SecItemDelete(query as CFDictionary)
        return record
    }

    // MARK: - Passkey root

    private static var rootQuery: [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: rootService,
            kSecAttrAccount as String: rootAccount,
            kSecAttrAccessGroup as String: keychainGroup,
        ]
    }

    /// The 32-byte passkey root, or nil when the wallet has not installed one.
    static func readRoot() -> [UInt8]? {
        var query = rootQuery
        query[kSecReturnData as String] = true
        var item: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess,
              let data = item as? Data, data.count == 32 else { return nil }
        return [UInt8](data)
    }

    /// Writes the root as 32 raw bytes, on this device only: never in a
    /// backup, never in iCloud Keychain. A new device gets its own from the
    /// seed when the wallet is set up there. Returns the keychain's status:
    /// errSecSuccess when saved.
    @discardableResult
    static func writeRoot(_ root: Data) -> OSStatus {
        let update: [String: Any] = [
            kSecValueData as String: root,
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
        ]
        let status = SecItemUpdate(rootQuery as CFDictionary, update as CFDictionary)
        guard status == errSecItemNotFound else { return status }
        var add = rootQuery
        add[kSecValueData as String] = root
        add[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        add[kSecAttrSynchronizable as String] = false
        return SecItemAdd(add as CFDictionary, nil)
    }

    static func clearRoot() {
        SecItemDelete(rootQuery as CFDictionary)
    }

    // MARK: - Encoding

    /// Unpadded base64url, the encoding of every id and handle in a record.
    static func base64urlEncode(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    /// Accepts base64url or standard base64, padded or not; nil when the string is neither.
    static func base64urlDecode(_ string: String) -> Data? {
        var b64 = string
            .trimmingCharacters(in: .whitespaces)
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        while b64.hasSuffix("=") { b64.removeLast() }
        b64 += String(repeating: "=", count: (4 - b64.count % 4) % 4)
        return Data(base64Encoded: b64)
    }
}
