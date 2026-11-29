// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

package org.privasys.nativekeys

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import expo.modules.kotlin.modules.Module
import expo.modules.kotlin.modules.ModuleDefinition
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import org.json.JSONArray
import org.json.JSONObject
import org.privasys.wallet.passkey.PasskeyRecord
import org.privasys.wallet.passkey.PasskeyRootStore
import org.privasys.wallet.passkey.PasskeyStore
import org.privasys.wallet.passkey.SyncedPasskeyDerivation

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
    }

    override fun definition() = ModuleDefinition {
        Name("NativeKeys")

        AsyncFunction("generateKey") { keyId: String, requireBiometric: Boolean ->
            runBlocking(Dispatchers.IO) { generateKeyImpl(keyId, requireBiometric) }
        }

        AsyncFunction("sign") { keyId: String, dataBase64url: String ->
            runBlocking(Dispatchers.IO) { signImpl(keyId, dataBase64url) }
        }

        AsyncFunction("keyExists") { keyId: String ->
            keyStore.containsAlias(aliasFor(keyId))
        }

        AsyncFunction("deleteKey") { keyId: String ->
            val alias = aliasFor(keyId)
            if (keyStore.containsAlias(alias)) keyStore.deleteEntry(alias)
        }

        AsyncFunction("getPublicKey") { keyId: String ->
            runBlocking(Dispatchers.IO) { getPublicKeyImpl(keyId) }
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

    private fun signImpl(keyId: String, dataBase64url: String): String {
        val alias = aliasFor(keyId)
        val entry = keyStore.getEntry(alias, null) as? KeyStore.PrivateKeyEntry
            ?: throw IllegalStateException("key not found")

        val data = base64urlDecode(dataBase64url)
        val sig = Signature.getInstance("SHA256withECDSA")
        sig.initSign(entry.privateKey)
        sig.update(data)
        val signature = sig.sign()
        return """{"signature":"${base64urlEncode(signature)}"}"""
    }

    private fun getPublicKeyImpl(keyId: String): String {
        val alias = aliasFor(keyId)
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

    private fun keyInfoJson(keyId: String, publicKey: ByteArray, hardwareBacked: Boolean): String {
        val b64 = base64urlEncode(publicKey)
        return """{"keyId":"$keyId","publicKey":"$b64","hardwareBacked":$hardwareBacked}"""
    }

    private fun base64urlEncode(data: ByteArray): String =
        Base64.encodeToString(data, Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING)

    private fun base64urlDecode(str: String): ByteArray =
        Base64.decode(str, Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING)
}
