// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

import Foundation
import NativeRaTlsC
import Security
import XCTest

@testable import KeyStoreGlue

/// The key store against the real library and the real Keychain. Losing the
/// library's memory is done by asking the library itself to forget a key
/// (the app's entry, not the glue's), which leaves the Keychain alone, as a
/// process ending does.
final class XWingKeyStoreDeviceTests: XCTestCase {
    private let service = "org.privasys.wallet.xwing-keys"
    private let info = Data("privasys-device-test/v1".utf8)
    private let aad = Data("test aad".utf8)
    private let message = Data("a message sealed to a key kept on the device".utf8)

    override func setUp() {
        super.setUp()
        clearKeychain()
    }

    override func tearDown() {
        clearKeychain()
        super.tearDown()
    }

    // MARK: - Tests

    func testAKeptKeyComesBackAfterTheLibraryLosesItAndStillOpens() throws {
        let (handle, pk) = try newKept()
        let sealed = try seal(to: pk)
        XCTAssertNotNil(open(handle, sealed)["ok"], "opens before")

        libraryForgets(handle)
        XCTAssertNotNil(open(handle, sealed)["error"], "the library no longer has it")
        XCTAssertNotNil(storedEntry(handle), "the Keychain still has it")

        XCTAssertEqual(XWingKeyStore.restoreAll(), 1)
        let opened = try XCTUnwrap(open(handle, sealed)["ok"] as? [String: Any])
        XCTAssertEqual(opened["pt"] as? String, hex(message))
    }

    func testRestoringAgainWhileTheLibraryHoldsTheKeyKeepsTheStoredCopy() throws {
        // JavaScript restarting without the process (an over-the-air update)
        // restores again: the library refuses a key it holds, and the stored
        // copy must survive for the next real restart.
        let (handle, pk) = try newKept()
        let sealed = try seal(to: pk)
        XCTAssertEqual(XWingKeyStore.restoreAll(), 0, "already held")
        XCTAssertNotNil(storedEntry(handle))

        libraryForgets(handle)
        XCTAssertEqual(XWingKeyStore.restoreAll(), 1)
        XCTAssertNotNil(open(handle, sealed)["ok"])
    }

    func testForgettingThroughTheAppDeletesTheStoredCopy() throws {
        let (handle, pk) = try newKept()
        let sealed = try seal(to: pk)
        let forgot = XWingKeyStore.crypto(json(["op": "xwing_key_forget", "handle": handle]))
        XCTAssertNotNil(parse(forgot)["ok"])
        XCTAssertNil(storedEntry(handle))
        XCTAssertEqual(XWingKeyStore.restoreAll(), 0)
        XCTAssertNotNil(open(handle, sealed)["error"])
    }

    func testTheStoredCopyIsThisDeviceOnlyAndNeverSynchronised() throws {
        let (handle, _) = try newKept()
        let attrs = try XCTUnwrap(storedAttributes(handle))
        XCTAssertEqual(attrs[kSecAttrAccessible as String] as? String,
                       kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly as String)
        let sync = attrs[kSecAttrSynchronizable as String]
        XCTAssertTrue(sync == nil || (sync as? NSNumber)?.boolValue == false, "synchronizable: \(String(describing: sync))")
    }

    func testExpiredAndOverlongStoredCopiesAreDeleted() throws {
        let now = UInt64(Date().timeIntervalSince1970)
        let expired = String(repeating: "a", count: 32)
        let overlong = String(repeating: "b", count: 32)
        addRaw(expired, sk: "00", expiresAt: now - 1)
        addRaw(overlong, sk: "00", expiresAt: now + 86_400 * 2)
        XCTAssertEqual(XWingKeyStore.restoreAll(), 0)
        XCTAssertNil(storedEntry(expired))
        XCTAssertNil(storedEntry(overlong))
    }

    func testTheAppsEntryNeverMakesAKeptKeyNorHandsOutAPrivateKey() throws {
        let refused = raw(["op": "xwing_key_new_persisted", "ttl_s": 60])
        XCTAssertNotNil(refused["error"])
        let made = XWingKeyStore.newPersisted(ttl: 60)
        XCTAssertFalse(made.contains("store_sk"), made)
        XCTAssertFalse(made.contains("\"sk\""), made)
        if let handle = (parse(made)["ok"] as? [String: Any])?["handle"] as? String {
            _ = XWingKeyStore.crypto(json(["op": "xwing_key_forget", "handle": handle]))
        }
    }

    func testAStaticPushKeyComesBackWithNoExpiryAndStillOpensPushes() throws {
        let (handle, pk) = try newStatic()
        let notify = Data("privasys-notify/v2".utf8)
        let sealed = try seal(to: pk, info: notify)
        let stored = try XCTUnwrap(storedEntry(handle))
        let entry = try XCTUnwrap(try JSONSerialization.jsonObject(with: stored) as? [String: Any])
        XCTAssertEqual(entry["static"] as? Bool, true)
        XCTAssertEqual(entry["use"] as? String, "notify")
        XCTAssertNil(entry["expires_at"], "a static key has no expiry")

        libraryForgets(handle)
        XCTAssertEqual(XWingKeyStore.restoreAll(), 1)
        let opened = try XCTUnwrap(open(handle, sealed, info: notify)["ok"] as? [String: Any])
        XCTAssertEqual(opened["pt"] as? String, hex(message))
        // A sweep leaves it, and its stored copy too.
        _ = XWingKeyStore.crypto(json(["op": "xwing_key_sweep"]))
        XCTAssertNotNil(storedEntry(handle))
        XCTAssertNotNil(open(handle, sealed, info: notify)["ok"])
    }

    func testAStaticPushKeyRefusesEveryOtherUse() throws {
        let (handle, pk) = try newStatic()
        for other in ["privasys-device-pairing/v2", "privasys-notify/v1", "privasys-device-test/v1", ""] {
            let otherInfo = Data(other.utf8)
            let sealed = try seal(to: pk, info: otherInfo)
            XCTAssertNotNil(open(handle, sealed, info: otherInfo)["error"], other)
        }
    }

    func testAnOrdinaryCopyMarkedWithoutExpiryIsStillDeleted() throws {
        // Only a copy the glue stored as static skips the expiry checks: an
        // ordinary entry with no expiry, or one set far ahead, is deleted.
        let noExpiry = String(repeating: "c", count: 32)
        var q = base(noExpiry)
        q[kSecValueData as String] = Data(json(["sk": "00"]).utf8)
        q[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        XCTAssertEqual(SecItemAdd(q as CFDictionary, nil), errSecSuccess)
        addRaw(String(repeating: "d", count: 32), sk: "00", expiresAt: UInt64.max)
        XCTAssertEqual(XWingKeyStore.restoreAll(), 0)
        XCTAssertNil(storedEntry(noExpiry))
        XCTAssertNil(storedEntry(String(repeating: "d", count: 32)))
    }

    // MARK: - Helpers

    private func newStatic() throws -> (String, String) {
        let made = XWingKeyStore.newStatic(use: "notify")
        XCTAssertFalse(made.contains("store_sk"), made)
        let ok = try XCTUnwrap(parse(made)["ok"] as? [String: Any], "newStatic: \(made)")
        return (try XCTUnwrap(ok["handle"] as? String), try XCTUnwrap(ok["pk"] as? String))
    }

    private func newKept() throws -> (String, String) {
        let made = XWingKeyStore.newPersisted(ttl: 600)
        let ok = try XCTUnwrap(parse(made)["ok"] as? [String: Any], "newPersisted: \(made)")
        return (try XCTUnwrap(ok["handle"] as? String), try XCTUnwrap(ok["pk"] as? String))
    }

    private func seal(to pk: String, info sealInfo: Data? = nil) throws -> String {
        let r = raw(["op": "xwing_seal", "pk": pk, "info": hex(sealInfo ?? info), "aad": hex(aad), "pt": hex(message)])
        return try XCTUnwrap((r["ok"] as? [String: Any])?["sealed"] as? String, "seal: \(r)")
    }

    /// Open through the app's path (the glue), as JavaScript does.
    private func open(_ handle: String, _ sealed: String, info openInfo: Data? = nil) -> [String: Any] {
        parse(XWingKeyStore.crypto(json(["op": "xwing_key_open", "handle": handle, "sealed": sealed,
                                         "info": hex(openInfo ?? info), "aad": hex(aad)])))
    }

    /// The library forgets; the glue is not told, so the Keychain keeps its copy.
    private func libraryForgets(_ handle: String) {
        let r = raw(["op": "xwing_key_forget", "handle": handle])
        XCTAssertNotNil(r["ok"], "forget: \(r)")
    }

    /// The app's entry of the library, called directly.
    private func raw(_ request: [String: Any]) -> [String: Any] {
        let out = json(request).withCString { ratls_crypto($0) }
        guard let out else { return ["error": "null"] }
        defer { ratls_free_string(out) }
        return parse(String(cString: out))
    }

    private func base(_ handle: String) -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword,
         kSecAttrService as String: service,
         kSecAttrAccount as String: handle]
    }

    private func storedEntry(_ handle: String) -> Data? {
        var q = base(handle)
        q[kSecReturnData as String] = true
        q[kSecAttrSynchronizable as String] = kSecAttrSynchronizableAny
        var out: CFTypeRef?
        return SecItemCopyMatching(q as CFDictionary, &out) == errSecSuccess ? out as? Data : nil
    }

    private func storedAttributes(_ handle: String) -> [String: Any]? {
        var q = base(handle)
        q[kSecReturnAttributes as String] = true
        q[kSecAttrSynchronizable as String] = kSecAttrSynchronizableAny
        var out: CFTypeRef?
        return SecItemCopyMatching(q as CFDictionary, &out) == errSecSuccess ? out as? [String: Any] : nil
    }

    private func addRaw(_ handle: String, sk: String, expiresAt: UInt64) {
        var q = base(handle)
        q[kSecValueData as String] = Data(json(["sk": sk, "expires_at": expiresAt]).utf8)
        q[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        XCTAssertEqual(SecItemAdd(q as CFDictionary, nil), errSecSuccess)
    }

    private func clearKeychain() {
        SecItemDelete([kSecClass as String: kSecClassGenericPassword,
                       kSecAttrService as String: service,
                       kSecAttrSynchronizable as String: kSecAttrSynchronizableAny] as CFDictionary)
    }

    private func json(_ obj: [String: Any]) -> String {
        String(data: try! JSONSerialization.data(withJSONObject: obj), encoding: .utf8)!
    }

    private func parse(_ s: String) -> [String: Any] {
        (try? JSONSerialization.jsonObject(with: Data(s.utf8)) as? [String: Any]) ?? ["error": "unparsable: \(s)"]
    }

    private func hex(_ d: Data) -> String { d.map { String(format: "%02x", $0) }.joined() }
}
