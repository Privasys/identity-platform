// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

import AuthenticationServices
import CryptoKit
import CryptoTokenKit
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

/// The holder dismissed the authentication asked for an approval signature.
/// The code is the same on Android, so JavaScript tells a cancel from a failure.
internal final class ApprovalCancelledException: Exception, @unchecked Sendable {
    override var code: String {
        "ERR_APPROVAL_CANCELLED"
    }

    override var reason: String {
        "cancelled: the authentication for this approval was dismissed"
    }
}

public class NativeKeysModule: Module {
    private static let keyTagPrefix = "org.privasys.wallet.key."
    // Approval and receive keys have their own prefixes, so they never share
    // a tag with a signing key of the same id, nor with each other.
    private static let approvalKeyTagPrefix = "org.privasys.wallet.approvalkey."
    private static let receiveKeyTagPrefix = "org.privasys.wallet.receivekey."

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

    // When the holder was last verified on signingContext, or nil. The window is
    // kept here too: after it the context is replaced, so a signature never
    // rides a Face ID older than this, whatever the system would allow.
    private static var signingVerifiedAt: Date?
    private static let signingWindow: TimeInterval = 60

    private static func makeSigningContext() -> LAContext {
        let ctx = LAContext()
        ctx.touchIDAuthenticationAllowableReuseDuration =
            min(signingWindow, LATouchIDAuthenticationMaximumAllowableReuseDuration)
        return ctx
    }

    // Holder keys of verifier credentials ("privasys.cred-holder." ids) never
    // ride the shared window above: they sign on a context of their own whose
    // reuse is capped at 30 seconds, kept here as well, so a presentation's
    // signature is covered only by a Face ID given for it, at most 30 s
    // earlier, and never by one given for anything else.
    static let holderKeyPrefix = "privasys.cred-holder."
    private static var holderContext = makeHolderContext()
    private static var holderVerifiedAt: Date?
    static let holderWindow: TimeInterval = 30

    private static func makeHolderContext() -> LAContext {
        let ctx = LAContext()
        ctx.touchIDAuthenticationAllowableReuseDuration =
            min(holderWindow, LATouchIDAuthenticationMaximumAllowableReuseDuration)
        return ctx
    }

    /** A holder key's signature, on the holder context (see holderContext). */
    private static func signWithHolderContext(tag: Data, data: Data) -> Data? {
        holderSign { ctx in trySign(tag: tag, data: data, context: ctx) }
    }

    /**
     * One holder-key signature, P-256 or ML-DSA alike: on the holder context
     * while its 30 s window lasts, else once on a fresh one (which prompts).
     */
    private static func holderSign(_ attempt: (LAContext) -> Data?) -> Data? {
        if let at = holderVerifiedAt, !(0..<holderWindow).contains(Date().timeIntervalSince(at)) {
            holderContext = makeHolderContext()
            holderVerifiedAt = nil
        }
        if let sig = attempt(holderContext) {
            if holderVerifiedAt == nil { holderVerifiedAt = Date() }
            return sig
        }
        let fresh = makeHolderContext()
        holderContext = fresh
        holderVerifiedAt = nil
        if let sig = attempt(fresh) {
            holderVerifiedAt = Date()
            return sig
        }
        return nil
    }

    // ML-DSA-65 holder keys (iOS 26 and later): a Secure Enclave key whose
    // wrapped form (only this phone's Secure Enclave can use it) is kept in the
    // keychain under its id, this device only. Same access as a P-256 holder
    // key, and signed on the same holder context.
    private static let mlDsaService = "org.privasys.wallet.mldsa-holder"

    private static func holderAccess() throws -> SecAccessControl {
        var flags: SecAccessControlCreateFlags = [.privateKeyUsage]
        flags.insert(biometricsAvailable() ? .biometryCurrentSet : .userPresence)
        guard let access = SecAccessControlCreateWithFlags(
            kCFAllocatorDefault, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, flags, nil
        ) else {
            throw KeyOperationException("failed to create access control")
        }
        return access
    }

    private static func mlDsaQuery(_ keyId: String) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: mlDsaService,
            kSecAttrAccount as String: keyId,
        ]
    }

    private static func loadMlDsaBlob(_ keyId: String) -> Data? {
        var q = mlDsaQuery(keyId)
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        var out: CFTypeRef?
        guard SecItemCopyMatching(q as CFDictionary, &out) == errSecSuccess else { return nil }
        return out as? Data
    }

    @available(iOS 26.0, *)
    private static func mlDsaSign(blob: Data, data: Data, context: LAContext) -> Data? {
        do {
            let key = try SecureEnclave.MLDSA65.PrivateKey(dataRepresentation: blob, authenticationContext: context)
            return try key.signature(for: data)
        } catch {
            lastSignError = error.localizedDescription
            return nil
        }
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

            // A verifier credential's holder key: its own context, 30 s at most.
            if keyId.hasPrefix(Self.holderKeyPrefix) {
                if let sig = Self.signWithHolderContext(tag: tag, data: data) {
                    return "{\"signature\":\"\(Self.base64urlEncode(sig))\"}"
                }
                throw KeyOperationException(Self.lastSignError)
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
            if let at = Self.signingVerifiedAt, !(0..<Self.signingWindow).contains(Date().timeIntervalSince(at)) {
                Self.signingContext = Self.makeSigningContext()
                Self.signingVerifiedAt = nil
            }
            if let sig = Self.trySign(tag: tag, data: data, context: Self.signingContext) {
                if Self.signingVerifiedAt == nil { Self.signingVerifiedAt = Date() }
                return "{\"signature\":\"\(Self.base64urlEncode(sig))\"}"
            }
            let fresh = Self.makeSigningContext()
            Self.signingContext = fresh
            Self.signingVerifiedAt = nil
            if let sig = Self.trySign(tag: tag, data: data, context: fresh) {
                Self.signingVerifiedAt = Date()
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
        // when biometry is unavailable. With allowPasscode (the app lock) the
        // phone's passcode may stand in for a Face ID that does not recognise
        // the holder; a key bound to the biometric then still asks for it.
        // With forHolderKeys (a sign-in that presents verifier credentials), the
        // same fresh Face ID also opens the holder keys' context, for 30 s at
        // most: the sign-in's own verification covers its presentation, in one
        // prompt. Without it the holder keys' context is left as it is, so no
        // other step-up (a vault approval, an app lock) ever covers them.
        AsyncFunction("authenticateForSigning") { (reason: String, allowPasscode: Bool, forHolderKeys: Bool?, promise: Promise) in
            let ctx = Self.makeSigningContext()
            Self.signingContext = ctx
            Self.signingVerifiedAt = nil
            // The holder keys share this one fresh context (one prompt), and
            // the wallet's own 30 s window (holderVerifiedAt) ends their use of
            // it, whatever the context's longer reuse would allow.
            if forHolderKeys == true {
                Self.holderContext = ctx
                Self.holderVerifiedAt = nil
            }
            // Biometrics when the phone has them; the device passcode otherwise
            // (the key itself is passcode-gated on such a phone, see generateKey).
            let policy: LAPolicy = Self.biometricsAvailable() && !allowPasscode
                ? .deviceOwnerAuthenticationWithBiometrics
                : .deviceOwnerAuthentication
            ctx.evaluatePolicy(policy, localizedReason: reason) { success, _ in
                if success && Self.signingContext === ctx { Self.signingVerifiedAt = Date() }
                if success && forHolderKeys == true && Self.holderContext === ctx { Self.holderVerifiedAt = Date() }
                promise.resolve(success)
            }
        }

        // Close the holder keys' window now: the next holder-key signature asks
        // for a Face ID of its own. Run after a pool fill (whose fresh keys'
        // first signatures prompt), so that prompt never covers an older
        // credential's presentation.
        // Every holder key of verifier credentials, and nothing else: the keys
        // whose tag is the signing prefix followed by the holder prefix. Used
        // when the credential store is lost. Returns how many were deleted.
        AsyncFunction("deleteAllHolderKeys") { () -> Int in
            let prefix = Self.keyTagPrefix + Self.holderKeyPrefix
            let query: [String: Any] = [
                kSecClass as String: kSecClassKey,
                kSecReturnAttributes as String: true,
                kSecMatchLimit as String: kSecMatchLimitAll,
            ]
            var items: CFTypeRef?
            guard SecItemCopyMatching(query as CFDictionary, &items) == errSecSuccess,
                  let list = items as? [[String: Any]] else { return 0 }
            var deleted = 0
            for attrs in list {
                guard let tag = attrs[kSecAttrApplicationTag as String] as? Data,
                      let name = String(data: tag, encoding: .utf8), name.hasPrefix(prefix) else { continue }
                let del: [String: Any] = [kSecClass as String: kSecClassKey, kSecAttrApplicationTag as String: tag]
                if SecItemDelete(del as CFDictionary) == errSecSuccess { deleted += 1 }
            }
            // ML-DSA holder keys: every item of their own service.
            let mlDsa: [String: Any] = [
                kSecClass as String: kSecClassGenericPassword,
                kSecAttrService as String: Self.mlDsaService,
                kSecReturnAttributes as String: true,
                kSecMatchLimit as String: kSecMatchLimitAll,
            ]
            var found: CFTypeRef?
            if SecItemCopyMatching(mlDsa as CFDictionary, &found) == errSecSuccess, let all = found as? [[String: Any]] {
                for attrs in all {
                    guard let account = attrs[kSecAttrAccount as String] as? String,
                          account.hasPrefix(Self.holderKeyPrefix) else { continue }
                    if SecItemDelete(Self.mlDsaQuery(account) as CFDictionary) == errSecSuccess { deleted += 1 }
                }
            }
            return deleted
        }

        // Whether this phone can make ML-DSA-65 holder keys: iOS 26 and later,
        // with a Secure Enclave.
        AsyncFunction("mlDsaHolderKeysAvailable") { () -> Bool in
            if #available(iOS 26.0, *) { return SecureEnclave.isAvailable }
            return false
        }

        // A new ML-DSA-65 holder key under keyId (a holder key id). Returns
        // {"publicKey": base64url of the 1952-byte public key}.
        AsyncFunction("generateMlDsaHolderKey") { (keyId: String) -> String in
            guard keyId.hasPrefix(Self.holderKeyPrefix) else { throw KeyOperationException("not a holder key id") }
            guard #available(iOS 26.0, *), SecureEnclave.isAvailable else {
                throw KeyOperationException("ML-DSA keys need iOS 26 and a Secure Enclave")
            }
            let key = try SecureEnclave.MLDSA65.PrivateKey(accessControl: try Self.holderAccess())
            SecItemDelete(Self.mlDsaQuery(keyId) as CFDictionary)
            var add = Self.mlDsaQuery(keyId)
            add[kSecValueData as String] = key.dataRepresentation
            add[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
            add[kSecAttrSynchronizable as String] = false
            let status = SecItemAdd(add as CFDictionary, nil)
            guard status == errSecSuccess else { throw KeyOperationException("could not keep the key (\(status))") }
            return "{\"publicKey\":\"\(Self.base64urlEncode(key.publicKey.rawRepresentation))\"}"
        }

        // An ML-DSA-65 signature (FIPS 204, empty context) with a holder key,
        // on the holder context: {"signature": base64url}.
        AsyncFunction("signMlDsaHolderKey") { (keyId: String, dataBase64url: String) -> String in
            guard keyId.hasPrefix(Self.holderKeyPrefix) else { throw KeyOperationException("not a holder key id") }
            guard let data = Self.base64urlDecode(dataBase64url) else { throw KeyOperationException("invalid base64url data") }
            guard #available(iOS 26.0, *) else { throw KeyOperationException("ML-DSA keys need iOS 26") }
            guard let blob = Self.loadMlDsaBlob(keyId) else { throw KeyOperationException("key not found") }
            if let sig = Self.holderSign({ ctx in Self.mlDsaSign(blob: blob, data: data, context: ctx) }) {
                return "{\"signature\":\"\(Self.base64urlEncode(sig))\"}"
            }
            throw KeyOperationException(Self.lastSignError)
        }

        AsyncFunction("deleteMlDsaHolderKey") { (keyId: String) in
            guard keyId.hasPrefix(Self.holderKeyPrefix) else { return }
            SecItemDelete(Self.mlDsaQuery(keyId) as CFDictionary)
        }

        AsyncFunction("endHolderKeyWindow") { () in
            Self.holderContext = Self.makeHolderContext()
            Self.holderVerifiedAt = nil
        }

        // keyExists, deleteKey and getPublicKey take an optional key kind:
        // omitted or "signing" is a key from generateKey, "approval" one from
        // generateApprovalKey and "receive" one from generateReceiveKey.

        AsyncFunction("keyExists") { (keyId: String, kind: String?) -> Bool in
            let tag = try Self.tag(for: keyId, kind: kind)
            return Self.loadPublicKey(tag: tag) != nil
        }

        AsyncFunction("deleteKey") { (keyId: String, kind: String?) in
            let tag = try Self.tag(for: keyId, kind: kind)
            let query: [String: Any] = [
                kSecClass as String: kSecClassKey,
                kSecAttrApplicationTag as String: tag,
                kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            ]
            SecItemDelete(query as CFDictionary)
        }

        AsyncFunction("getPublicKey") { (keyId: String, kind: String?) -> String in
            let tag = try Self.tag(for: keyId, kind: kind)
            guard let pubData = Self.loadPublicKey(tag: tag) else {
                throw KeyOperationException("key not found")
            }
            return Self.keyInfoJson(keyId: keyId, tag: tag, publicKey: pubData, hardwareBacked: true)
        }

        // ── Approval and receive keys ────────────────────────────────────
        // A phone's approval key signs the texts the wallet builds for an
        // approval, and nothing else. Its receive key does key agreement only.
        // The holder record pins both public keys.

        // The approval key: P-256 in the Secure Enclave, usable only after the
        // holder authenticates for each signature. With a biometric enrolled
        // it is bound to that enrolment (a changed Face ID invalidates it, and
        // the passcode does not stand in for it); on a phone with no usable
        // biometric the device passcode gates it. The choice is remembered, as
        // for generateKey, and reported as `protection`. An existing key is
        // returned as it is.
        AsyncFunction("generateApprovalKey") { (keyId: String) -> String in
            let tag = try Self.tag(for: keyId, kind: "approval")
            if let existingPub = Self.loadPublicKey(tag: tag) {
                return Self.keyInfoJson(keyId: keyId, tag: tag, publicKey: existingPub, hardwareBacked: true)
            }

            var accessFlags: SecAccessControlCreateFlags = [.privateKeyUsage]
            let protection: String
            if Self.biometricsAvailable() {
                accessFlags.insert(.biometryCurrentSet)
                protection = "biometric"
            } else {
                accessFlags.insert(.devicePasscode)
                protection = "passcode"
            }
            let pubData = try Self.createSecureEnclaveKey(tag: tag, flags: accessFlags)
            Self.rememberProtection(tag: tag, protection: protection)
            return Self.keyInfoJson(keyId: keyId, tag: tag, publicKey: pubData, hardwareBacked: true)
        }

        // One approval signature: ECDSA P-256 with SHA-256 over the given
        // bytes, DER encoded. The signature runs on a brand-new LAContext that
        // has never been evaluated and has no reuse window, so the Secure
        // Enclave asks for the holder's authentication for this signature, with
        // the given reason, and no earlier or later unlock ever covers it. A
        // dismissed prompt rejects with ERR_APPROVAL_CANCELLED.
        AsyncFunction("signApproval") { (keyId: String, textBase64url: String, reason: String) -> String in
            let tag = try Self.tag(for: keyId, kind: "approval")
            guard let data = Self.base64urlDecode(textBase64url) else {
                throw KeyOperationException("invalid base64url data")
            }

            let context = LAContext()
            context.localizedReason = reason
            context.touchIDAuthenticationAllowableReuseDuration = 0
            defer { context.invalidate() }

            guard let privateKey = Self.loadPrivateKey(tag: tag, context: context) else {
                throw KeyOperationException("approval key not found")
            }
            var error: Unmanaged<CFError>?
            guard let signature = SecKeyCreateSignature(
                privateKey,
                .ecdsaSignatureMessageX962SHA256,
                data as CFData,
                &error
            ) as Data? else {
                let failure = error?.takeRetainedValue()
                if let failure, Self.isCancellation(failure) {
                    throw ApprovalCancelledException()
                }
                throw KeyOperationException(failure?.localizedDescription ?? "unknown")
            }
            return "{\"signature\":\"\(Self.base64urlEncode(signature))\"}"
        }

        // The receive key: P-256 in the Secure Enclave, for key agreement
        // (.ecdhKeyExchangeStandard) only. It needs the phone unlocked but no
        // authentication of its own: it can never sign, so it authorises
        // nothing, and whatever it opens is used by a flow that asks for the
        // holder's approval itself. The Secure Enclave gives a key no purpose,
        // so this module keeps it apart: sign and signApproval look only under
        // their own tags and never reach it. An existing key is returned as it is.
        AsyncFunction("generateReceiveKey") { (keyId: String) -> String in
            let tag = try Self.tag(for: keyId, kind: "receive")
            if let existingPub = Self.loadPublicKey(tag: tag) {
                return Self.keyInfoJson(keyId: keyId, tag: tag, publicKey: existingPub, hardwareBacked: true)
            }
            let pubData = try Self.createSecureEnclaveKey(tag: tag, flags: [.privateKeyUsage])
            Self.rememberProtection(tag: tag, protection: "none")
            return Self.keyInfoJson(keyId: keyId, tag: tag, publicKey: pubData, hardwareBacked: true)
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

    /// The tag of a key of the given kind: nil or "signing", "approval" or "receive".
    private static func tag(for keyId: String, kind: String?) throws -> Data {
        switch kind ?? "signing" {
        case "signing":
            return tag(for: keyId)
        case "approval":
            return (approvalKeyTagPrefix + keyId).data(using: .utf8)!
        case "receive":
            return (receiveKeyTagPrefix + keyId).data(using: .utf8)!
        default:
            throw KeyOperationException("unknown key kind: \(kind ?? "")")
        }
    }

    /// Creates a permanent P-256 key in the Secure Enclave under the given
    /// tag, usable only while the phone is unlocked, never leaving this
    /// device, and gated by the given flags. Returns its SEC1 uncompressed
    /// public key.
    private static func createSecureEnclaveKey(tag: Data, flags: SecAccessControlCreateFlags) throws -> Data {
        guard let access = SecAccessControlCreateWithFlags(
            kCFAllocatorDefault,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            flags,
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
        guard let publicKey = SecKeyCopyPublicKey(privateKey),
              let pubData = SecKeyCopyExternalRepresentation(publicKey, nil) as Data? else {
            throw KeyOperationException("failed to export public key")
        }
        return pubData
    }

    /// Whether a failed Secure Enclave operation means the holder dismissed
    /// the authentication, as opposed to it failing. The Keychain, Local
    /// Authentication and CryptoTokenKit each report it in their own domain.
    private static func isCancellation(_ error: CFError) -> Bool {
        let nsError = (error as Error) as NSError
        switch nsError.domain {
        case NSOSStatusErrorDomain:
            return nsError.code == Int(errSecUserCanceled)
        case LAErrorDomain:
            return nsError.code == LAError.Code.userCancel.rawValue
                || nsError.code == LAError.Code.appCancel.rawValue
                || nsError.code == LAError.Code.systemCancel.rawValue
        case TKErrorDomain:
            return nsError.code == TKError.Code.canceledByUser.rawValue
        default:
            return false
        }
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
        keyInfoJson(keyId: keyId, tag: tag(for: keyId), publicKey: publicKey, hardwareBacked: hardwareBacked)
    }

    private static func keyInfoJson(keyId: String, tag: Data, publicKey: Data, hardwareBacked: Bool) -> String {
        let b64 = base64urlEncode(publicKey)
        let prot = protection(tag: tag)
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
