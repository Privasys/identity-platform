// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

import CryptoKit
import Foundation
import XCTest

@testable import SyncedPasskeyDerivation

/// The synced passkey derivation against the vector the wallet's
/// src/__tests__/website-passkeys.test.ts and the Android provider's
/// SyncedPasskeyDerivationTest use: change them only together.
final class SyncedPasskeyDerivationTests: XCTestCase {
    private let seed = [UInt8](0x00...0x1f)
    private let r = [UInt8](0xa0...0xaf)
    private let rpId = "example.com"

    private let expectedRoot = "dbf48f5caf769655c82494e38ee824617874a623539f5b33640abe1cdb9dedf5"
    private let expectedScalar = "9c69d00194d9cd3bee2b12c2ab4be00f72f6e23b7ca186c39d0d3f52cb3caf54"
    private let expectedPublicKey =
        "04685fddec15bcd5babcb8be6b181a43964279b8f9cc63a7620f9f5b9fdcd0094a" +
        "3c2506a8b0a00426b39c47475b61423a3074a0f9092735b9b868c26571c48556"

    private func hex<S: Sequence>(_ bytes: S) -> String where S.Element == UInt8 {
        bytes.map { String(format: "%02x", $0) }.joined()
    }

    /// The root is derived by the wallet's JavaScript, not by the extension;
    /// computing it here checks the vector end to end, from the seed.
    private func root() -> [UInt8] {
        let key = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: seed),
            salt: Data(),
            info: Data("privasys-website-passkeys/v1".utf8),
            outputByteCount: 32
        )
        return key.withUnsafeBytes { Array($0) }
    }

    func testRootMatchesTheVector() {
        XCTAssertEqual(hex(root()), expectedRoot)
    }

    func testScalarMatchesTheVector() {
        XCTAssertEqual(hex(derivePasskeyScalar(root: root(), r: r, rpId: rpId)), expectedScalar)
    }

    func testPublicKeyMatchesTheVector() throws {
        let key = try P256.Signing.PrivateKey(rawRepresentation: derivePasskeyScalar(root: root(), r: r, rpId: rpId))
        XCTAssertEqual(hex(key.publicKey.x963Representation), expectedPublicKey)
    }

    func testAnotherSiteGetsAnotherKey() {
        let other = derivePasskeyScalar(root: root(), r: r, rpId: "example.org")
        XCTAssertNotEqual(hex(other), expectedScalar)
    }

    func testADerSignatureVerifiesAgainstTheDerivedKey() throws {
        let key = try P256.Signing.PrivateKey(rawRepresentation: derivePasskeyScalar(root: root(), r: r, rpId: rpId))
        let message = Data("authData || clientDataHash".utf8)
        let signature = try key.signature(for: message)
        XCTAssertEqual(signature.derRepresentation.first, 0x30)
        XCTAssertTrue(key.publicKey.isValidSignature(signature, for: message))
    }

    func testReductionStaysInRange() {
        // 0 maps to 1, and n - 1 (which reduces to 0) maps to 1 too.
        let one = [UInt8](repeating: 0, count: 31) + [0x01]
        XCTAssertEqual(reduceToP256Scalar([UInt8](repeating: 0, count: 48)), one)
        let orderMinusOne = kP256OrderMinusOne.flatMap { limb in
            (0..<8).map { UInt8(truncatingIfNeeded: limb >> UInt64(56 - $0 * 8)) }
        }
        XCTAssertEqual(reduceToP256Scalar([UInt8](repeating: 0, count: 16) + orderMinusOne), one)
    }

    func testCredentialIdKindsTellApart() {
        XCTAssertTrue(isSyncedCredentialId([kSyncedCredentialVersion] + r))
        XCTAssertFalse(isSyncedCredentialId([UInt8](repeating: 0, count: 32)))
    }
}
