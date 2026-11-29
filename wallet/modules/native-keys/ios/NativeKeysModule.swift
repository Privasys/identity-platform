// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

import AuthenticationServices
import ExpoModulesCore
import Security
import LocalAuthentication

/// The passkey root handed to setPasskeyRoot was not 32 bytes of base64url.
internal final class InvalidPasskeyRootException: Exception, @unchecked Sendable {
    override var reason: String {
        "the passkey root must be 32 bytes, base64url"
    }
}

/// importWebsitePasskeys was given something other than a JSON array.
internal final class InvalidPasskeyListException: Exception, @unchecked Sendable {
    override var reason: String {
        "the website passkey list must be a JSON array"
    }
}

/// A key operation failed. The JavaScript promise rejects with the reason,
/// as it does on Android.
internal final class KeyOperationException: GenericException<String>, @unchecked Sendable {
    override var reason: String {
        param
    }
}

public class NativeKeysModule: Module {
    private static let keyTagPrefix = "org.privasys.wallet.key."

    // Shared biometric grace window. A single "connect" action signs several
    // times on the same Secure Enclave key back-to-back — the FIDO2 assertion,
    // the EncAuth voucher, and one voucher per extra app host (multi-app
    // attestation). Without a reuse window each SecKeyCreateSignature prompts
    // Face ID again, so one connect became three prompts. Binding signing to a
    // shared LAContext with a short reuse duration means the first signature
    // prompts and the rest of the burst ride that authentication; once the
    // window lapses the next signature prompts afresh. Public-key reads never
    // use this context, so they never prompt.
    private static var signingContext = makeSigningContext()

    private static func makeSigningContext() -> LAContext {
        let ctx = LAContext()
        ctx.touchIDAuthenticationAllowableReuseDuration =
            min(60, LATouchIDAuthenticationMaximumAllowableReuseDuration)
        return ctx
    }

    public func definition() -> ModuleDefinition {
        Name("NativeKeys")

        AsyncFunction("generateKey") { (keyId: String, requireBiometric: Bool) -> String in
            let tag = Self.tag(for: keyId)

            // Return existing key if present
            if let existingPub = Self.loadPublicKey(tag: tag) {
                let info = Self.keyInfoJson(keyId: keyId, publicKey: existingPub, hardwareBacked: true)
                return info
            }

            // A key the holder must be present to use. With a biometric enrolled
            // it is bound to that enrolment (a changed Face ID invalidates it);
            // on a phone with no working biometric it is gated by the device
            // passcode instead, so the wallet still works, and the choice is
            // remembered so the attestation can say which (key_protection).
            var accessFlags: SecAccessControlCreateFlags = [.privateKeyUsage]
            var protection = "none"
            if requireBiometric {
                if Self.biometricsAvailable() {
                    accessFlags.insert(.biometryCurrentSet)
                    protection = "biometric"
                } else {
                    accessFlags.insert(.userPresence)
                    protection = "passcode"
                }
            }

            guard let access = SecAccessControlCreateWithFlags(
                kCFAllocatorDefault,
                kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                accessFlags,
                nil
            ) else {
                throw KeyOperationException("failed to create access control")
            }

            let attributes: [String: Any] = [
                kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
                kSecAttrKeySizeInBits as String: 256,
                kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
                kSecPrivateKeyAttrs as String: [
                    kSecAttrIsPermanent as String: true,
                    kSecAttrApplicationTag as String: tag,
                    kSecAttrAccessControl as String: access
                ] as [String: Any]
            ]

            var error: Unmanaged<CFError>?
            guard let privateKey = SecKeyCreateRandomKey(attributes as CFDictionary, &error) else {
                throw KeyOperationException(error?.takeRetainedValue().localizedDescription ?? "unknown")
            }
            Self.rememberProtection(tag: tag, protection: protection)

            guard let publicKey = SecKeyCopyPublicKey(privateKey) else {
                throw KeyOperationException("failed to get public key")
            }

            guard let pubData = SecKeyCopyExternalRepresentation(publicKey, nil) as Data? else {
                throw KeyOperationException("failed to export public key")
            }

            return Self.keyInfoJson(keyId: keyId, publicKey: pubData, hardwareBacked: true)
        }

        AsyncFunction("sign") { (keyId: String, dataBase64url: String) -> String in
            let tag = Self.tag(for: keyId)

            guard let data = Self.base64urlDecode(dataBase64url) else {
                throw KeyOperationException("invalid base64url data")
            }

            // Sign with the shared biometric context so a burst of signatures
            // in one ceremony rides a single Face ID (see signingContext).
            //
            // An LAContext is good for ONE authentication. Its reuse window
            // lets a burst of Secure Enclave operations ride that single Face
            // ID, but once the window lapses the context is spent: the next
            // operation FAILS instead of prompting again. The context here is
            // static and was only ever replaced by an explicit step-up, so the
            // first signature more than a minute after the last one failed and
            // kept failing. On a wallet set up minutes earlier that was every
            // WIA enrolment, which is what put the identity verifier out of
            // reach (2026-08-26).
            //
            // So a failure is retried exactly once on a FRESH context, which is
            // guaranteed unspent and prompts. The burst optimisation is intact:
            // the retry only runs when the fast path has already failed.
            if let sig = Self.trySign(tag: tag, data: data, context: Self.signingContext) {
                return "{\"signature\":\"\(Self.base64urlEncode(sig))\"}"
            }
            let fresh = Self.makeSigningContext()
            Self.signingContext = fresh
            if let sig = Self.trySign(tag: tag, data: data, context: fresh) {
                return "{\"signature\":\"\(Self.base64urlEncode(sig))\"}"
            }
            throw KeyOperationException(Self.lastSignError)
        }

        // Force a fresh biometric bound to the signing context for a sensitive
        // step-up (e.g. a vault approval). A brand-new context never silently
        // reuses an earlier unlock, so this always prompts; binding the
        // signature that immediately follows to the same context means that one
        // prompt also authorises the operation-bound signature, instead of the
        // caller showing its own biometric gate AND the Secure Enclave prompting
        // again on the signature (two Face IDs). Resolves false on cancel or
        // when biometry is unavailable.
        AsyncFunction("authenticateForSigning") { (reason: String, promise: Promise) in
            let ctx = Self.makeSigningContext()
            Self.signingContext = ctx
            // Biometrics when the phone has them; the device passcode otherwise
            // (the key itself is passcode-gated on such a phone, see generateKey).
            let policy: LAPolicy = Self.biometricsAvailable()
                ? .deviceOwnerAuthenticationWithBiometrics
                : .deviceOwnerAuthentication
            ctx.evaluatePolicy(policy, localizedReason: reason) { success, _ in
                promise.resolve(success)
            }
        }

        AsyncFunction("keyExists") { (keyId: String) -> Bool in
            let tag = Self.tag(for: keyId)
            return Self.loadPublicKey(tag: tag) != nil
        }

        AsyncFunction("deleteKey") { (keyId: String) in
            let tag = Self.tag(for: keyId)
            let query: [String: Any] = [
                kSecClass as String: kSecClassKey,
                kSecAttrApplicationTag as String: tag,
                kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            ]
            SecItemDelete(query as CFDictionary)
        }

        AsyncFunction("getPublicKey") { (keyId: String) -> String in
            let tag = Self.tag(for: keyId)
            guard let pubData = Self.loadPublicKey(tag: tag) else {
                throw KeyOperationException("key not found")
            }
            return Self.keyInfoJson(keyId: keyId, publicKey: pubData, hardwareBacked: true)
        }

        // ── Website passkeys ─────────────────────────────────────────────
        // The passkey provider extension (modules/passkey-provider) keeps one
        // record per passkey and derives the keys of "synced" ones from a root
        // the wallet gives it. PasskeyStore.swift, compiled into this module
        // and into the extension, is the only store of both.

        AsyncFunction("setPasskeyRoot") { (rootB64url: String) in
            guard let root = PasskeyStore.base64urlDecode(rootB64url), root.count == 32 else {
                throw InvalidPasskeyRootException()
            }
            let status = PasskeyStore.writeRoot(root)
            guard status == errSecSuccess else {
                throw KeyOperationException("the passkey root could not be saved (keychain status \(status), group \(PasskeyStore.keychainGroup))")
            }
        }

        AsyncFunction("clearPasskeyRoot") {
            PasskeyStore.clearRoot()
        }

        // What JavaScript sees of a record: every field but keyRef, which
        // names a key on this device and means nothing anywhere else.
        AsyncFunction("listWebsitePasskeys") { () -> String in
            let list: [[String: Any]] = PasskeyStore.list().map { record -> [String: Any] in
                [
                    "rpId": record.rpId,
                    "credentialId": record.credentialId,
                    "userName": record.userName,
                    "userHandle": record.userHandle,
                    "kind": record.kind,
                    "createdAt": record.createdAt,
                ]
            }
            guard let data = try? JSONSerialization.data(withJSONObject: list),
                  let json = String(data: data, encoding: .utf8) else {
                return "[]"
            }
            return json
        }

        AsyncFunction("importWebsitePasskeys") { (json: String) -> Int in
            guard let data = json.data(using: .utf8),
                  let parsed = try? JSONSerialization.jsonObject(with: data),
                  let entries = parsed as? [[String: Any]] else {
                throw InvalidPasskeyListException()
            }

            var added: [PasskeyRecord] = []
            for entry in entries {
                // Synced passkeys only: a local one's key stays on the device
                // that made it, so its record would be useless anywhere else.
                guard (entry["kind"] as? String) == PasskeyRecord.kindSynced,
                      let rpId = entry["rpId"] as? String, !rpId.isEmpty,
                      let credentialId = (entry["credentialId"] as? String).flatMap({ PasskeyStore.base64urlDecode($0) }),
                      Self.isSyncedCredentialId(credentialId)
                else { continue }
                if PasskeyStore.contains(rpId: rpId, credentialId: credentialId) { continue }

                var createdAt = Int64(Date().timeIntervalSince1970 * 1000)
                if let given = (entry["createdAt"] as? NSNumber)?.int64Value, given > 0 {
                    createdAt = given
                }
                let record = PasskeyRecord(
                    rpId: rpId,
                    credentialId: credentialId,
                    kind: PasskeyRecord.kindSynced,
                    keyRef: "",
                    userHandle: (entry["userHandle"] as? String).flatMap { PasskeyStore.base64urlDecode($0) } ?? Data(),
                    userName: entry["userName"] as? String ?? "",
                    createdAt: createdAt
                )
                if PasskeyStore.save(record) {
                    added.append(record)
                }
            }

            // Tell the OS about them, or AutoFill never offers them. Passkey
            // identities need iOS 17, as does the extension that serves them.
            if #available(iOS 17.0, *), !added.isEmpty {
                let identities: [ASCredentialIdentity] = added.map { record -> ASCredentialIdentity in
                    ASPasskeyCredentialIdentity(
                        relyingPartyIdentifier: record.rpId,
                        userName: record.userName,
                        credentialID: record.credentialIdData,
                        userHandle: record.userHandleData
                    )
                }
                ASCredentialIdentityStore.shared.saveCredentialIdentities(identities) { _, error in
                    if let error {
                        // Non-fatal: the records are there and the provider
                        // list still finds them; only the suggestion waits.
                        NSLog("NativeKeys: identity-store save failed: %@", error.localizedDescription)
                    }
                }
            }
            return added.count
        }

        AsyncFunction("deleteWebsitePasskey") { (rpId: String, credentialIdB64url: String) in
            guard let credentialId = PasskeyStore.base64urlDecode(credentialIdB64url) else { return }
            // A local passkey's Secure Enclave key goes with it; a synced one has none.
            let record = PasskeyStore.delete(rpId: rpId, credentialId: credentialId)

            if #available(iOS 17.0, *) {
                let identity = ASPasskeyCredentialIdentity(
                    relyingPartyIdentifier: rpId,
                    userName: record?.userName ?? "",
                    credentialID: credentialId,
                    userHandle: record?.userHandleData ?? Data()
                )
                ASCredentialIdentityStore.shared.removeCredentialIdentities([identity]) { _, error in
                    if let error {
                        NSLog("NativeKeys: identity-store removal failed: %@", error.localizedDescription)
                    }
                }
            }
        }
    }

    // MARK: - Website Passkeys

    /// 0x01 followed by 16 random bytes: the shape of a synced credential id.
    private static func isSyncedCredentialId(_ credentialId: Data) -> Bool {
        credentialId.count == 17 && credentialId.first == 0x01
    }

    // MARK: - Helpers

    /// Last failure from `trySign`, so the retry can report why BOTH attempts
    /// failed rather than a bare "unknown".
    private static var lastSignError = "unknown"

    /// One signing attempt on the given context. nil on any failure, with the
    /// reason recorded in `lastSignError`.
    private static func trySign(tag: Data, data: Data, context: LAContext) -> Data? {
        guard let privateKey = loadPrivateKey(tag: tag, context: context) else {
            lastSignError = "key not found"
            return nil
        }
        var error: Unmanaged<CFError>?
        guard let signature = SecKeyCreateSignature(
            privateKey,
            .ecdsaSignatureMessageX962SHA256,
            data as CFData,
            &error
        ) as Data? else {
            lastSignError = error?.takeRetainedValue().localizedDescription ?? "unknown"
            return nil
        }
        return signature
    }

    private static func tag(for keyId: String) -> Data {
        (keyTagPrefix + keyId).data(using: .utf8)!
    }

    private static func loadPrivateKey(tag: Data, context: LAContext? = nil) -> SecKey? {
        var query: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: tag,
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecReturnRef as String: true,
        ]
        // Bind the biometric authentication to the caller's context so the
        // Secure Enclave can honour its reuse window; omitted for public-key
        // reads, which must never prompt.
        if let context = context {
            query[kSecUseAuthenticationContext as String] = context
        }
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        guard status == errSecSuccess else { return nil }
        return (item as! SecKey)
    }

    private static func loadPublicKey(tag: Data) -> Data? {
        guard let privateKey = loadPrivateKey(tag: tag),
              let publicKey = SecKeyCopyPublicKey(privateKey),
              let pubData = SecKeyCopyExternalRepresentation(publicKey, nil) as Data?
        else { return nil }
        return pubData
    }

    /// Whether a biometric is enrolled and usable right now.
    private static func biometricsAvailable() -> Bool {
        var err: NSError?
        return LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &err)
    }

    private static let protectionPrefix = "org.privasys.wallet.keyprotection."

    /// Remembers how a key gates its use, so key info can report it later.
    private static func rememberProtection(tag: Data, protection: String) {
        UserDefaults.standard.set(protection, forKey: protectionPrefix + base64urlEncode(tag))
    }

    /// How a key gates its use: "biometric" (the default for keys made before
    /// this was recorded), "passcode" or "none".
    private static func protection(tag: Data) -> String {
        UserDefaults.standard.string(forKey: protectionPrefix + base64urlEncode(tag)) ?? "biometric"
    }

    private static func keyInfoJson(keyId: String, publicKey: Data, hardwareBacked: Bool) -> String {
        let b64 = base64urlEncode(publicKey)
        let prot = protection(tag: tag(for: keyId))
        return """
        {"keyId":"\(keyId)","publicKey":"\(b64)","hardwareBacked":\(hardwareBacked),"protection":"\(prot)"}
        """
    }

    private static func base64urlEncode(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    private static func base64urlDecode(_ string: String) -> Data? {
        var b64 = string
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        let pad = (4 - b64.count % 4) % 4
        b64 += String(repeating: "=", count: pad)
        return Data(base64Encoded: b64)
    }
}
