// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

package org.privasys.nativekeys

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.util.Base64
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import expo.modules.kotlin.Promise
import expo.modules.kotlin.exception.CodedException
import expo.modules.kotlin.modules.Module
import expo.modules.kotlin.modules.ModuleDefinition
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.NamedParameterSpec
import org.json.JSONArray
import org.json.JSONObject
import org.privasys.wallet.passkey.PasskeyRecord
import org.privasys.wallet.passkey.PasskeyRootStore
import org.privasys.wallet.passkey.PasskeyStore
import org.privasys.wallet.passkey.SyncedPasskeyDerivation

/**
 * The holder dismissed the authentication asked for an approval signature.
 * The code is the same on iOS, so JavaScript tells a cancel from a failure.
 */
internal class ApprovalCancelledException : CodedException(
    "ERR_APPROVAL_CANCELLED",
    "cancelled: the authentication for this approval was dismissed",
    null
)

class NativeKeysModule : Module() {
    private val keyStore: KeyStore by lazy {
        KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
    }

    companion object {
        // Cryptographic unlock window for a signing key after a strong biometric.
        // This is the hardware layer that BACKS the JS "Biometric Grace Period"
        // (settings.gracePeriodSec): it MUST be >= the largest grace option
        // (GRACE_OPTIONS max = 60s) so the key is still unlocked whenever the JS
        // gate decides to skip re-prompting. The margin above 60 covers the
        // biometric→signature delay. Not user-facing — it is the enforcement
        // ceiling, distinct from the user's re-prompt cadence.
        private const val AUTH_VALIDITY_SECONDS = 75

        // Key kinds, as JavaScript names them. A missing kind is a signing key.
        private const val KIND_SIGNING = "signing"
        private const val KIND_APPROVAL = "approval"
        private const val KIND_RECEIVE = "receive"
        private const val KIND_ATTESTED = "attested"

        // The id prefix of every holder key of verifier credentials (services/credential-keys).
        private const val HOLDER_KEY_PREFIX = "privasys.cred-holder."

        // An attested key's attestation challenge: KeyMint takes at most 128 bytes.
        private const val MAX_CHALLENGE_BYTES = 128

        // ML-DSA in the Keystore: Android 17, API 37.
        private const val ANDROID_17 = 37
        private const val ML_DSA = "ML-DSA"
        private const val ML_DSA_65_PUBLIC_KEY_BYTES = 1952
        // The SubjectPublicKeyInfo header of an ML-DSA-65 key (RFC 9881):
        // SEQUENCE, SEQUENCE { OID 2.16.840.1.101.3.4.3.18 }, BIT STRING.
        private val ML_DSA_65_SPKI_PREFIX = byteArrayOf(
            0x30, 0x82.toByte(), 0x07, 0xb2.toByte(), 0x30, 0x0b, 0x06, 0x09,
            0x60, 0x86.toByte(), 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12,
            0x03, 0x82.toByte(), 0x07, 0xa1.toByte(), 0x00
        )
    }

    override fun definition() = ModuleDefinition {
        Name("NativeKeys")

        AsyncFunction("generateKey") { keyId: String, requireBiometric: Boolean ->
            runBlocking(Dispatchers.IO) { generateKeyImpl(keyId, requireBiometric) }
        }

        AsyncFunction("sign") { keyId: String, dataBase64url: String ->
            runBlocking(Dispatchers.IO) { signImpl(keyId, dataBase64url) }
        }

        // keyExists, deleteKey and getPublicKey take an optional key kind:
        // omitted or "signing" is a key from generateKey, "approval" one from
        // generateApprovalKey and "receive" one from generateReceiveKey.

        AsyncFunction("keyExists") { keyId: String, kind: String? ->
            keyStore.containsAlias(aliasFor(keyId, kind))
        }

        AsyncFunction("deleteKey") { keyId: String, kind: String? ->
            val alias = aliasFor(keyId, kind)
            if (keyStore.containsAlias(alias)) keyStore.deleteEntry(alias)
        }

        AsyncFunction("getPublicKey") { keyId: String, kind: String? ->
            runBlocking(Dispatchers.IO) { getPublicKeyImpl(keyId, aliasFor(keyId, kind)) }
        }

        // ── Approval and receive keys ────────────────────────────────────
        // A phone's approval key signs the texts the wallet builds for an
        // approval, and nothing else. Its receive key does key agreement only.
        // The holder record pins both public keys.

        AsyncFunction("generateApprovalKey") { keyId: String ->
            runBlocking(Dispatchers.IO) { generateApprovalKeyImpl(keyId) }
        }

        AsyncFunction("signApproval") { keyId: String, textBase64url: String, reason: String, promise: Promise ->
            signApprovalImpl(keyId, textBase64url, reason, promise)
        }

        // ── Attested keys ────────────────────────────────────────────────
        // A signing key whose Keystore attestation certificate carries a
        // challenge the caller names, made in secure hardware, with its chain
        // returned for a verifier to check. Its own namespace, so it can never
        // replace a signing, approval or receive key.

        AsyncFunction("generateAttestedKey") { keyId: String, challengeBase64url: String, authSeconds: Int ->
            runBlocking(Dispatchers.IO) { generateAttestedKeyImpl(keyId, challengeBase64url, authSeconds) }
        }

        AsyncFunction("attestationChain") { keyId: String ->
            runBlocking(Dispatchers.IO) { chainJson(aliasFor(keyId, KIND_ATTESTED)) }
        }

        // Every holder key of verifier credentials (attested keys whose id has
        // the holder prefix), and nothing else. Used when the credential store
        // is lost. Returns how many were deleted.
        AsyncFunction("deleteAllHolderKeys") {
            val prefix = aliasFor(HOLDER_KEY_PREFIX, KIND_ATTESTED)
            var deleted = 0
            for (alias in keyStore.aliases().toList()) {
                if (alias.startsWith(prefix)) {
                    keyStore.deleteEntry(alias)
                    deleted++
                }
            }
            deleted
        }

        AsyncFunction("signAttested") { keyId: String, dataBase64url: String ->
            runBlocking(Dispatchers.IO) { signWithAlias(aliasFor(keyId, KIND_ATTESTED), dataBase64url) }
        }

        // ML-DSA-65 holder keys: Android 17 (API 37) and later, on hardware
        // whose Keystore has them. Whether the phone is recent enough; the
        // key itself may still be refused, and the wallet then makes a P-256 one.
        AsyncFunction("mlDsaHolderKeysAvailable") {
            Build.VERSION.SDK_INT >= ANDROID_17
        }

        AsyncFunction("generateAttestedMlDsaKey") { keyId: String, challengeBase64url: String, authSeconds: Int ->
            runBlocking(Dispatchers.IO) { generateAttestedMlDsaKeyImpl(keyId, challengeBase64url, authSeconds) }
        }

        // An ML-DSA-65 signature (FIPS 204, empty context) with an attested
        // holder key: {"signature": base64url, raw}.
        AsyncFunction("signAttestedMlDsa") { keyId: String, dataBase64url: String ->
            runBlocking(Dispatchers.IO) {
                require(keyId.startsWith(HOLDER_KEY_PREFIX)) { "not a holder key id" }
                val entry = keyStore.getEntry(aliasFor(keyId, KIND_ATTESTED), null) as? KeyStore.PrivateKeyEntry
                    ?: throw IllegalStateException("key not found")
                val sig = Signature.getInstance(ML_DSA)
                sig.initSign(entry.privateKey)
                sig.update(base64urlDecode(dataBase64url))
                JSONObject().put("signature", base64urlEncode(sig.sign())).toString()
            }
        }

        AsyncFunction("generateReceiveKey") { keyId: String ->
            runBlocking(Dispatchers.IO) { generateReceiveKeyImpl(keyId) }
        }

        // ── Website passkeys ─────────────────────────────────────────────
        // The credential provider (modules/passkey-provider) keeps one record
        // per passkey and derives the keys of "synced" ones from a root the
        // wallet gives it. Its PasskeyStore and PasskeyRootStore are the only
        // store of both; these functions go through them. The provider runs
        // in this app's process.

        AsyncFunction("setPasskeyRoot") { rootB64url: String ->
            val root = PasskeyStore.decodeB64url(rootB64url)
            if (root == null || root.size != 32) {
                throw IllegalArgumentException("the passkey root must be 32 bytes, base64url")
            }
            try {
                PasskeyRootStore.write(hostContext, root)
            } finally {
                root.fill(0)
            }
        }

        AsyncFunction("clearPasskeyRoot") {
            PasskeyRootStore.clear(hostContext)
        }

        AsyncFunction("listWebsitePasskeys") {
            listWebsitePasskeysImpl()
        }

        AsyncFunction("importWebsitePasskeys") { json: String ->
            importWebsitePasskeysImpl(json)
        }

        AsyncFunction("deleteWebsitePasskey") { rpId: String, credentialIdB64url: String ->
            deleteWebsitePasskeyImpl(rpId, credentialIdB64url)
        }
    }

    private val hostContext: Context
        get() = appContext.reactContext ?: throw IllegalStateException("no React context")

    // ─── Website passkey records ───────────────────────────────────────
    //
    // What JavaScript sees of a record: every field but keyRef, which names a
    // key on this device and means nothing anywhere else.

    private fun listWebsitePasskeysImpl(): String {
        val out = JSONArray()
        for (record in PasskeyStore.list(hostContext)) {
            out.put(JSONObject().apply {
                put("rpId", record.rpId)
                put("credentialId", record.credentialId)
                put("userName", record.userName)
                put("userHandle", record.userHandle)
                put("kind", record.kind)
                put("createdAt", record.createdAt)
            })
        }
        return out.toString()
    }

    private fun importWebsitePasskeysImpl(json: String): Int {
        val entries = try {
            JSONArray(json)
        } catch (_: Exception) {
            throw IllegalArgumentException("the website passkey list must be a JSON array")
        }
        val context = hostContext
        val added = mutableListOf<PasskeyRecord>()
        for (i in 0 until entries.length()) {
            val entry = entries.optJSONObject(i) ?: continue
            // Synced passkeys only: a local one's key stays on the device that
            // made it, so its record would be useless anywhere else.
            if (entry.optString("kind", "") != PasskeyRecord.KIND_SYNCED) continue
            val rpId = entry.optString("rpId", "")
            val credentialId = PasskeyStore.decodeB64url(entry.optString("credentialId", "")) ?: continue
            if (rpId.isEmpty() || !SyncedPasskeyDerivation.isSyncedCredentialId(credentialId)) continue
            if (PasskeyStore.contains(context, rpId, credentialId)) continue
            if (added.any { it.rpId == rpId && it.credentialId == PasskeyStore.encodeB64url(credentialId) }) continue

            // Android has no identity store to register with: the provider
            // lists the store each time the system asks.
            added += PasskeyRecord(
                rpId = rpId,
                credentialId = PasskeyStore.encodeB64url(credentialId),
                kind = PasskeyRecord.KIND_SYNCED,
                keyRef = "",
                userHandle = PasskeyStore.normaliseB64url(entry.optString("userHandle", "")),
                userName = entry.optString("userName", ""),
                createdAt = entry.optLong("createdAt", 0L).takeIf { it > 0 } ?: System.currentTimeMillis(),
            )
        }
        if (!PasskeyStore.put(context, added)) throw IllegalStateException("the website passkeys could not be saved")
        return added.size
    }

    private fun deleteWebsitePasskeyImpl(rpId: String, credentialIdB64url: String) {
        val credentialId = PasskeyStore.decodeB64url(credentialIdB64url) ?: return
        // A local passkey's Keystore key goes with it; a synced one has none.
        PasskeyStore.delete(hostContext, rpId, credentialId)
    }

    private fun aliasFor(keyId: String) = "org.privasys.wallet.key.$keyId"

    // Approval and receive keys have their own prefixes, so they never share
    // an alias with a signing key of the same id, nor with each other.
    private fun aliasFor(keyId: String, kind: String?): String = when (kind ?: KIND_SIGNING) {
        KIND_SIGNING -> aliasFor(keyId)
        KIND_APPROVAL -> "org.privasys.wallet.approvalkey.$keyId"
        KIND_RECEIVE -> "org.privasys.wallet.receivekey.$keyId"
        KIND_ATTESTED -> "org.privasys.wallet.attestedkey.$keyId"
        else -> throw IllegalArgumentException("unknown key kind: $kind")
    }

    // ─── Approval keys ─────────────────────────────────────────────────

    /**
     * The approval key: P-256 for signing only, in StrongBox when the phone
     * has it and the TEE otherwise, usable only after the holder authenticates
     * for each signature. An existing key is returned as it is.
     *
     * Android 11 (API 30) and later: timeout 0 (each use) with a strong
     * biometric or the device credential, so a phone without a biometric
     * signs with its PIN. Such a key is not invalidated by a new biometric
     * enrolment: the PIN unlocks it anyway, so someone who could enrol a
     * finger could already sign, and keeping the key spares the holder a
     * re-enrolment after adding or removing a fingerprint.
     *
     * Android 8 to 10: a per-use key can be unlocked only by a strong
     * biometric through a CryptoObject, so the key is biometric only, it is
     * invalidated by a new enrolment (there the enrolment is the only way in),
     * and a phone with no biometric enrolled cannot create it.
     */
    private fun generateApprovalKeyImpl(keyId: String): String {
        val alias = aliasFor(keyId, KIND_APPROVAL)
        if (keyStore.containsAlias(alias)) {
            return getPublicKeyImpl(keyId, alias)
        }
        return generateInSecureHardware(keyId, alias) { strongBox ->
            val builder = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
                .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                .setDigests(KeyProperties.DIGEST_SHA256)
                .setUserAuthenticationRequired(true)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                builder.setUserAuthenticationParameters(
                    0,
                    KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL
                )
                builder.setInvalidatedByBiometricEnrollment(false)
            } else {
                @Suppress("DEPRECATION")
                builder.setUserAuthenticationValidityDurationSeconds(-1)
                builder.setInvalidatedByBiometricEnrollment(true)
            }
            if (strongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                builder.setIsStrongBoxBacked(true)
            }
            builder.build()
        }
    }

    /**
     * One approval signature: a BiometricPrompt bound by a CryptoObject to a
     * Signature initialised for the approval key, so the authentication
     * unlocks this one signature and nothing else, then ECDSA P-256 with
     * SHA-256 over the given bytes, DER encoded. The prompt's title is the
     * given reason. A dismissed prompt rejects with ERR_APPROVAL_CANCELLED;
     * an unrecognised finger leaves the prompt open for another try.
     */
    private fun signApprovalImpl(keyId: String, textBase64url: String, reason: String, promise: Promise) {
        val activity = appContext.currentActivity as? FragmentActivity
            ?: throw IllegalStateException("no foreground activity to ask for the approval")
        val entry = keyStore.getEntry(aliasFor(keyId, KIND_APPROVAL), null) as? KeyStore.PrivateKeyEntry
            ?: throw IllegalStateException("approval key not found")
        val data = base64urlDecode(textBase64url)

        // Initialising needs no authentication; it throws here if the key can
        // no longer be used (KeyPermanentlyInvalidatedException).
        val signature = Signature.getInstance("SHA256withECDSA")
        signature.initSign(entry.privateKey)

        val promptInfo = BiometricPrompt.PromptInfo.Builder().setTitle(reason).apply {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                setAllowedAuthenticators(
                    BiometricManager.Authenticators.BIOMETRIC_STRONG or BiometricManager.Authenticators.DEVICE_CREDENTIAL
                )
            } else {
                // Below Android 11 the device credential cannot unlock a
                // CryptoObject, so the prompt offers the biometric and a cancel.
                setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                setNegativeButtonText(activity.getString(android.R.string.cancel))
            }
        }.build()

        val callback = object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                val unlocked = result.cryptoObject?.signature
                if (unlocked == null) {
                    promise.reject(CodedException("ERR_KEY_OPERATION", "the authentication returned no signature", null))
                    return
                }
                try {
                    unlocked.update(data)
                    promise.resolve("""{"signature":"${base64urlEncode(unlocked.sign())}"}""")
                } catch (e: Exception) {
                    promise.reject(CodedException("ERR_KEY_OPERATION", e.message ?: e.toString(), e))
                }
            }

            override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                when (errorCode) {
                    BiometricPrompt.ERROR_USER_CANCELED,
                    BiometricPrompt.ERROR_NEGATIVE_BUTTON,
                    BiometricPrompt.ERROR_CANCELED -> promise.reject(ApprovalCancelledException())
                    else -> promise.reject(
                        CodedException("ERR_APPROVAL_AUTHENTICATION", "the authentication for this approval failed: $errString", null)
                    )
                }
            }
        }

        // The prompt is a fragment of the activity, so it is shown from the
        // main thread; the callback runs there too.
        activity.runOnUiThread {
            try {
                BiometricPrompt(activity, ContextCompat.getMainExecutor(activity), callback)
                    .authenticate(promptInfo, BiometricPrompt.CryptoObject(signature))
            } catch (e: Exception) {
                promise.reject(CodedException("ERR_APPROVAL_AUTHENTICATION", e.message ?: e.toString(), e))
            }
        }
    }

    // ─── Receive keys ──────────────────────────────────────────────────

    /**
     * The receive key: P-256 for key agreement (ECDH) only, in StrongBox when
     * the phone has it and the TEE otherwise, usable while the phone is
     * unlocked. It needs no authentication of its own: it can never sign, so
     * it authorises nothing, and whatever it opens is used by a flow that asks
     * for the holder's approval itself. An existing key is returned as it is.
     *
     * The Android Keystore does key agreement from Android 12 (API 31); on
     * older phones this refuses rather than make a key of another purpose.
     */
    private fun generateReceiveKeyImpl(keyId: String): String {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) {
            throw UnsupportedOperationException(
                "a receive key needs Android 12 (API 31) or later: the Android Keystore does key agreement only from there"
            )
        }
        val alias = aliasFor(keyId, KIND_RECEIVE)
        if (keyStore.containsAlias(alias)) {
            return getPublicKeyImpl(keyId, alias)
        }
        return generateInSecureHardware(keyId, alias) { strongBox ->
            val builder = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_AGREE_KEY)
                .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                .setUnlockedDeviceRequired(true)
            if (strongBox) builder.setIsStrongBoxBacked(true)
            builder.build()
        }
    }

    // ─── Secure hardware ───────────────────────────────────────────────

    /**
     * Generates a P-256 key pair from the spec that `spec` builds, first in
     * StrongBox and, if that fails (no StrongBox, or StrongBox refuses the
     * parameters), in the TEE. A key that ends up outside secure hardware is
     * deleted and refused. Returns the key info JSON.
     */
    private fun generateInSecureHardware(
        keyId: String,
        alias: String,
        spec: (strongBox: Boolean) -> KeyGenParameterSpec
    ): String {
        val keyPair = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            try {
                generateEcKeyPair(spec(true))
            } catch (_: Exception) {
                generateEcKeyPair(spec(false))
            }
        } else {
            generateEcKeyPair(spec(false))
        }
        if (!isInSecureHardware(keyPair.private)) {
            keyStore.deleteEntry(alias)
            throw IllegalStateException("this phone keeps keys outside secure hardware, so it cannot hold this key")
        }
        return keyInfoJson(keyId, encodeUncompressedPoint(keyPair.public as ECPublicKey), true)
    }

    private fun generateEcKeyPair(spec: KeyGenParameterSpec): KeyPair {
        val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
        kpg.initialize(spec)
        return kpg.generateKeyPair()
    }

    /** Whether the Keystore holds this key in the TEE or StrongBox. */
    private fun isInSecureHardware(key: PrivateKey): Boolean {
        val info = KeyFactory.getInstance(key.algorithm, "AndroidKeyStore")
            .getKeySpec(key, KeyInfo::class.java)
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            info.securityLevel == KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT ||
                info.securityLevel == KeyProperties.SECURITY_LEVEL_STRONGBOX ||
                info.securityLevel == KeyProperties.SECURITY_LEVEL_UNKNOWN_SECURE
        } else {
            @Suppress("DEPRECATION")
            val inside = info.isInsideSecureHardware
            inside
        }
    }

    private fun generateKeyImpl(keyId: String, requireBiometric: Boolean): String {
        val alias = aliasFor(keyId)

        // Return existing key if present
        if (keyStore.containsAlias(alias)) {
            return getPublicKeyImpl(keyId)
        }

        val paramBuilder = KeyGenParameterSpec.Builder(
            alias,
            KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY
        )
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)

        // Try StrongBox first, fall back to TEE
        var hardwareBacked = true
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            paramBuilder.setIsStrongBoxBacked(true)
        }

        if (requireBiometric) {
            // Time-bound, NOT per-use: a strong biometric authenticated within
            // AUTH_VALIDITY_SECONDS unlocks the key, so a single OS biometric
            // shown by the signing flow (fido2 register/authenticate, vault
            // approval) covers the whole ceremony. A per-use key (timeout 0)
            // would instead demand a CryptoObject-bound BiometricPrompt on every
            // signature — which the flows do not do, giving KEY_USER_NOT_AUTHENTICATED.
            paramBuilder.setUserAuthenticationRequired(true)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                // Strong biometric OR device credential: mirrors the OS prompts
                // (which allow a passcode fallback), so either unlocks the key.
                // If StrongBox rejects this combination the catch below retries
                // on the TEE, which is still hardware-backed.
                paramBuilder.setUserAuthenticationParameters(
                    AUTH_VALIDITY_SECONDS,
                    KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL
                )
            } else {
                @Suppress("DEPRECATION")
                paramBuilder.setUserAuthenticationValidityDurationSeconds(AUTH_VALIDITY_SECONDS)
            }
        }

        try {
            val kpg = KeyPairGenerator.getInstance(
                KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore"
            )
            kpg.initialize(paramBuilder.build())
            val keyPair = kpg.generateKeyPair()
            val pubBytes = encodeUncompressedPoint(keyPair.public as ECPublicKey)
            return keyInfoJson(keyId, pubBytes, hardwareBacked)
        } catch (e: Exception) {
            // StrongBox not available — retry without it
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                paramBuilder.setIsStrongBoxBacked(false)
                hardwareBacked = true // TEE is still hardware-backed
                val kpg = KeyPairGenerator.getInstance(
                    KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore"
                )
                kpg.initialize(paramBuilder.build())
                val keyPair = kpg.generateKeyPair()
                val pubBytes = encodeUncompressedPoint(keyPair.public as ECPublicKey)
                return keyInfoJson(keyId, pubBytes, hardwareBacked)
            }
            throw e
        }
    }

    // Failures throw, so the JavaScript promise rejects with the reason.

    private fun signImpl(keyId: String, dataBase64url: String): String = signWithAlias(aliasFor(keyId), dataBase64url)

    private fun signWithAlias(alias: String, dataBase64url: String): String {
        val entry = keyStore.getEntry(alias, null) as? KeyStore.PrivateKeyEntry
            ?: throw IllegalStateException("key not found")

        val data = base64urlDecode(dataBase64url)
        val sig = Signature.getInstance("SHA256withECDSA")
        sig.initSign(entry.privateKey)
        sig.update(data)
        val signature = sig.sign()
        return """{"signature":"${base64urlEncode(signature)}"}"""
    }

    private fun getPublicKeyImpl(keyId: String, alias: String = aliasFor(keyId)): String {
        val cert = keyStore.getCertificate(alias)
            ?: throw IllegalStateException("key not found")
        val ecPub = cert.publicKey as? ECPublicKey
            ?: throw IllegalStateException("not an EC key")
        val pubBytes = encodeUncompressedPoint(ecPub)
        return keyInfoJson(keyId, pubBytes, true)
    }

    private fun encodeUncompressedPoint(pub: ECPublicKey): ByteArray {
        val x = pub.w.affineX.toByteArray().padOrTrim(32)
        val y = pub.w.affineY.toByteArray().padOrTrim(32)
        return byteArrayOf(0x04) + x + y
    }

    private fun ByteArray.padOrTrim(len: Int): ByteArray {
        return when {
            size == len -> this
            size > len -> copyOfRange(size - len, size) // strip leading zero
            else -> ByteArray(len - size) + this         // left-pad
        }
    }

    // ─── Attested keys ─────────────────────────────────────────────────

    /**
     * A new attested key: P-256 for signing only, its attestation certificate
     * carrying `challenge` (the raw bytes the caller names, at most 128), in
     * StrongBox when the phone has it and the TEE otherwise, usable for
     * `authSeconds` (1 to AUTH_VALIDITY_SECONDS) after a strong biometric or
     * the device credential (Android 10: after the holder authenticates, the
     * only form its Keystore offers for a time-bound key). A key already under this id is replaced: the
     * challenge is fixed when a key is made, so a new challenge means a new
     * key. A key outside secure hardware, or one without a chain, is deleted
     * and refused. Returns the key info with "chain": standard base64 DER,
     * leaf first.
     */
    private fun generateAttestedKeyImpl(keyId: String, challengeBase64url: String, authSeconds: Int): String {
        val challenge = base64urlDecode(challengeBase64url)
        require(challenge.isNotEmpty() && challenge.size <= MAX_CHALLENGE_BYTES) { "the attestation challenge must be 1 to $MAX_CHALLENGE_BYTES bytes" }
        require(authSeconds in 1..AUTH_VALIDITY_SECONDS) { "authSeconds must be 1 to $AUTH_VALIDITY_SECONDS" }
        val alias = aliasFor(keyId, KIND_ATTESTED)
        if (keyStore.containsAlias(alias)) keyStore.deleteEntry(alias)
        val info = generateInSecureHardware(keyId, alias) { strongBox ->
            val builder = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
                .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                .setDigests(KeyProperties.DIGEST_SHA256)
                .setAttestationChallenge(challenge)
                .setUserAuthenticationRequired(true)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                builder.setUserAuthenticationParameters(
                    authSeconds,
                    KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL
                )
            } else {
                // Android 10: a time-bound key is unlocked by any authentication
                // the lock screen accepts within the window (biometric or
                // credential); the kind cannot be narrowed there.
                @Suppress("DEPRECATION")
                builder.setUserAuthenticationValidityDurationSeconds(authSeconds)
            }
            if (strongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) builder.setIsStrongBoxBacked(true)
            builder.build()
        }
        val chain = try {
            chainArray(alias)
        } catch (e: Exception) {
            keyStore.deleteEntry(alias)
            throw e
        }
        return JSONObject(info).put("chain", chain).toString()
    }

    /**
     * An ML-DSA-65 holder key in the TEE, attested with the challenge, usable
     * for authSeconds after a strong biometric or the device passcode, as a
     * P-256 holder key is. A key outside secure hardware, or one that is not
     * ML-DSA-65, is deleted and refused. Returns {"publicKey": base64url of
     * the 1952-byte key, "chain": [...]}.
     */
    @android.annotation.SuppressLint("NewApi")
    private fun generateAttestedMlDsaKeyImpl(keyId: String, challengeBase64url: String, authSeconds: Int): String {
        require(Build.VERSION.SDK_INT >= ANDROID_17) { "ML-DSA keys need Android 17" }
        require(keyId.startsWith(HOLDER_KEY_PREFIX)) { "not a holder key id" }
        val challenge = base64urlDecode(challengeBase64url)
        require(challenge.isNotEmpty() && challenge.size <= MAX_CHALLENGE_BYTES) { "the attestation challenge must be 1 to $MAX_CHALLENGE_BYTES bytes" }
        require(authSeconds in 1..AUTH_VALIDITY_SECONDS) { "authSeconds must be 1 to $AUTH_VALIDITY_SECONDS" }
        val alias = aliasFor(keyId, KIND_ATTESTED)
        if (keyStore.containsAlias(alias)) keyStore.deleteEntry(alias)
        try {
            val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
                .setAlgorithmParameterSpec(NamedParameterSpec("ML-DSA-65"))
                .setAttestationChallenge(challenge)
                .setUserAuthenticationRequired(true)
                .setUserAuthenticationParameters(
                    authSeconds,
                    KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL
                )
                .build()
            val kpg = KeyPairGenerator.getInstance(ML_DSA, "AndroidKeyStore")
            kpg.initialize(spec)
            val pair = kpg.generateKeyPair()
            if (!isInSecureHardware(pair.private)) throw IllegalStateException("this phone keeps ML-DSA keys outside secure hardware")
            val spki = pair.public.encoded
            if (spki.size != ML_DSA_65_SPKI_PREFIX.size + ML_DSA_65_PUBLIC_KEY_BYTES ||
                !spki.copyOfRange(0, ML_DSA_65_SPKI_PREFIX.size).contentEquals(ML_DSA_65_SPKI_PREFIX)
            ) {
                throw IllegalStateException("the Keystore gave a key that is not ML-DSA-65")
            }
            val raw = spki.copyOfRange(ML_DSA_65_SPKI_PREFIX.size, spki.size)
            return JSONObject()
                .put("keyId", keyId)
                .put("publicKey", base64urlEncode(raw))
                .put("hardwareBacked", true)
                .put("chain", chainArray(alias))
                .toString()
        } catch (e: Exception) {
            if (keyStore.containsAlias(alias)) keyStore.deleteEntry(alias)
            throw e
        }
    }

    /** The key's attestation chain, leaf first, each certificate standard base64 DER. */
    private fun chainArray(alias: String): JSONArray {
        val certs = keyStore.getCertificateChain(alias)
        if (certs == null || certs.size < 2) throw IllegalStateException("this phone gave no attestation chain for the key")
        val out = JSONArray()
        for (c in certs) out.put(Base64.encodeToString(c.encoded, Base64.NO_WRAP))
        return out
    }

    private fun chainJson(alias: String): String {
        if (!keyStore.containsAlias(alias)) throw IllegalStateException("key not found")
        return JSONObject().put("chain", chainArray(alias)).toString()
    }

    private fun keyInfoJson(keyId: String, publicKey: ByteArray, hardwareBacked: Boolean): String {
        val b64 = base64urlEncode(publicKey)
        return """{"keyId":"$keyId","publicKey":"$b64","hardwareBacked":$hardwareBacked}"""
    }

    private fun base64urlEncode(data: ByteArray): String =
        Base64.encodeToString(data, Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING)

    private fun base64urlDecode(str: String): ByteArray =
        Base64.decode(str, Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING)
}
