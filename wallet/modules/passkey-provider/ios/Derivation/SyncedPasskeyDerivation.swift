// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

// Key derivation for "backed up to your devices" website passkeys. Compiled
// into the PasskeyProvider extension (app.plugin.js copies it there) and into
// the Swift package next to this folder, whose test checks it against the
// vector the wallet's JavaScript and the Android provider are checked against.
// CryptoKit and Foundation only, so it builds on macOS for that test.

import CryptoKit
import Foundation

/// First byte of a synced credential id ("synced v1"). A synced id is this
/// byte followed by 16 random bytes; a local id is SHA-256 of the public key,
/// 32 bytes, so the length and first byte tell them apart.
let kSyncedCredentialVersion: UInt8 = 0x01
let kSyncedCredentialIdLength = 17

/// n - 1 for P-256, as four 64-bit limbs, most significant first.
/// n = FFFFFFFF 00000000 FFFFFFFF FFFFFFFF BCE6FAAD A7179E84 F3B9CAC2 FC632551.
let kP256OrderMinusOne: [UInt64] = [
    0xFFFF_FFFF_0000_0000,
    0xFFFF_FFFF_FFFF_FFFF,
    0xBCE6_FAAD_A717_9E84,
    0xF3B9_CAC2_FC63_2550
]

/// Whether a credential id is a synced one, by its shape alone.
func isSyncedCredentialId(_ credentialId: [UInt8]) -> Bool {
    credentialId.count == kSyncedCredentialIdLength && credentialId.first == kSyncedCredentialVersion
}

/// A synced website passkey's private scalar (32 bytes, big-endian), from the
/// passkey root, the credential's random part `r` and the site:
///
///   okm    = HKDF-SHA256(ikm = root, salt = r, info = "privasys-website-passkey/v1" || 0x00 || rpId, L = 48)
///   scalar = (BE-int(okm) mod (n - 1)) + 1
///
/// The same reduction as the wallet's holder-keys.ts and
/// services/website-passkeys.ts: 48 bytes keep the bias negligible and the +1
/// keeps the scalar out of zero. Binding rpId into the info means the same r
/// on another site gives another, unrelated key.
func derivePasskeyScalar(root: [UInt8], r: [UInt8], rpId: String) -> [UInt8] {
    var info = Array("privasys-website-passkey/v1".utf8)
    info.append(0x00)
    info.append(contentsOf: Array(rpId.utf8))
    let okm = HKDF<SHA256>.deriveKey(
        inputKeyMaterial: SymmetricKey(data: root),
        salt: r,
        info: info,
        outputByteCount: 48
    )
    var wide = okm.withUnsafeBytes { Array($0) }
    defer { wipe(&wide) }
    return reduceToP256Scalar(wide)
}

/// (BE-int(bytes) mod (n - 1)) + 1 as 32 big-endian bytes.
///
/// Binary long division one bit at a time: shift the remainder left, bring in
/// the next bit, and subtract the modulus whenever the result reached it. The
/// remainder stays below n - 1 < 2^256, so after a shift it is below 2^257:
/// four limbs plus the one bit shifted out of the top. The subtraction is
/// always computed and then selected with a mask, so the time taken does not
/// depend on the key's bits.
func reduceToP256Scalar(_ bytes: [UInt8]) -> [UInt8] {
    let m = kP256OrderMinusOne
    var acc: [UInt64] = [0, 0, 0, 0]
    var diff: [UInt64] = [0, 0, 0, 0]
    defer {
        for i in 0..<4 { acc[i] = 0; diff[i] = 0 }
    }

    for byte in bytes {
        for bit in stride(from: 7, through: 0, by: -1) {
            let incoming = UInt64((byte >> UInt8(bit)) & 1)
            let carry = acc[0] >> 63
            acc[0] = (acc[0] << 1) | (acc[1] >> 63)
            acc[1] = (acc[1] << 1) | (acc[2] >> 63)
            acc[2] = (acc[2] << 1) | (acc[3] >> 63)
            acc[3] = (acc[3] << 1) | incoming

            var borrow: UInt64 = 0
            for i in stride(from: 3, through: 0, by: -1) {
                let (d1, o1) = acc[i].subtractingReportingOverflow(m[i])
                let (d2, o2) = d1.subtractingReportingOverflow(borrow)
                diff[i] = d2
                borrow = (o1 || o2) ? 1 : 0
            }

            // Keep the difference when the 257-bit value was at least m:
            // a bit went out of the top, or the subtraction did not borrow.
            let useDiff = carry | (borrow ^ 1)
            let mask = 0 &- useDiff
            for i in 0..<4 {
                acc[i] = (diff[i] & mask) | (acc[i] & ~mask)
            }
        }
    }

    // + 1. The remainder is at most n - 2, so this never overflows 256 bits.
    var carryIn: UInt64 = 1
    for i in stride(from: 3, through: 0, by: -1) {
        let (sum, overflow) = acc[i].addingReportingOverflow(carryIn)
        acc[i] = sum
        carryIn = overflow ? 1 : 0
    }

    var out = [UInt8](repeating: 0, count: 32)
    for i in 0..<4 {
        for j in 0..<8 {
            out[i * 8 + j] = UInt8(truncatingIfNeeded: acc[i] >> UInt64(56 - j * 8))
        }
    }
    return out
}

/// Best-effort scrub of key material held in a byte array.
func wipe(_ bytes: inout [UInt8]) {
    for i in bytes.indices { bytes[i] = 0 }
}
