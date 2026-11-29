// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

package org.privasys.wallet.passkey

import android.content.Context
import android.content.SharedPreferences
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import org.json.JSONObject
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * One website passkey this device holds, in the shape both platforms store.
 *
 * credentialId and userHandle are unpadded base64url. keyRef names the
 * Keystore key of a local passkey and is empty for a synced one, whose key is
 * derived each time it signs. createdAt is in milliseconds.
 */
data class PasskeyRecord(
    val rpId: String,
    val credentialId: String,
    val kind: String,
    val keyRef: String,
    val userHandle: String,
    val userName: String,
    val createdAt: Long,
) {
    val accountKey: String get() = PasskeyStore.accountKey(rpId, credentialId)

    fun toJson(): JSONObject = JSONObject().apply {
        put("rpId", rpId)
        put("credentialId", credentialId)
        put("kind", kind)
        put("keyRef", keyRef)
        put("userHandle", userHandle)
        put("userName", userName)
        put("createdAt", createdAt)
    }

    companion object {
        const val KIND_LOCAL = "local"
        const val KIND_SYNCED = "synced"

        /** A record from its stored JSON, or null when the JSON is not a usable record. */
        fun fromJson(json: JSONObject): PasskeyRecord? {
            val rpId = json.optString("rpId", "")
            val credentialId = json.optString("credentialId", "")
            val kind = json.optString("kind", "")
            val keyRef = json.optString("keyRef", "")
            if (rpId.isEmpty()) return null
            if (kind != KIND_LOCAL && kind != KIND_SYNCED) return null
            // A local passkey without its key could never sign.
            if (kind == KIND_LOCAL && keyRef.isEmpty()) return null
            val id = PasskeyStore.decodeB64url(credentialId) ?: return null
            if (id.isEmpty() || PasskeyStore.encodeB64url(id) != credentialId) return null
            return PasskeyRecord(
                rpId = rpId,
                credentialId = credentialId,
                kind = kind,
                keyRef = keyRef,
                userHandle = json.optString("userHandle", ""),
                userName = json.optString("userName", ""),
                createdAt = json.optLong("createdAt", 0L),
            )
        }
    }
}

/**
 * The website passkey records of this device: the one store the credential
 * provider and the wallet (NativeKeysModule, which depends on this library)
 * both read and write.
 *
 * Private SharedPreferences [PREFS], one entry per passkey under
 * [accountKey] ("rpId:credentialId", the id in unpadded base64url), whose
 * value is [PasskeyRecord.toJson]. iOS keeps the same records under the same
 * account key in its shared keychain group.
 */
object PasskeyStore {
    const val PREFS = "org.privasys.wallet.passkeys"

    fun accountKey(rpId: String, credentialId: String): String = "$rpId:$credentialId"

    /**
     * The store before this one: its records under another name and key, each
     * naming its local passkey's Keystore key as "keyAlias". Nothing reads
     * them, so the first use of the store in a process deletes them and the
     * keys they name. Nothing is left to delete after that.
     */
    private const val LEGACY_PREFS = "org.privasys.wallet.credentials"

    @Volatile private var legacyPurged = false

    private fun purgeLegacy(context: Context) {
        if (legacyPurged) return
        synchronized(this) {
            if (legacyPurged) return
            try {
                val app = context.applicationContext
                val old = app.getSharedPreferences(LEGACY_PREFS, Context.MODE_PRIVATE)
                val aliases = old.all.values.mapNotNull { value ->
                    (value as? String)?.let { try { JSONObject(it).optString("keyAlias", "") } catch (_: Exception) { "" } }
                }.filter { it.isNotEmpty() }
                if (aliases.isNotEmpty()) {
                    val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
                    for (alias in aliases) {
                        try {
                            if (keyStore.containsAlias(alias)) keyStore.deleteEntry(alias)
                        } catch (_: Exception) {
                            // The next key still goes.
                        }
                    }
                }
                if (old.all.isNotEmpty()) old.edit().clear().commit()
                app.deleteSharedPreferences(LEGACY_PREFS)
            } catch (_: Exception) {
                // Tried again in the next process.
                return
            }
            legacyPurged = true
        }
    }

    private fun prefs(context: Context): SharedPreferences {
        purgeLegacy(context)
        return context.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
    }

    private fun parse(value: Any?): PasskeyRecord? {
        if (value !is String) return null
        return try { PasskeyRecord.fromJson(JSONObject(value)) } catch (_: Exception) { null }
    }

    /** Every usable record. An entry whose key does not match its record is skipped. */
    fun list(context: Context): List<PasskeyRecord> =
        prefs(context).all.mapNotNull { (key, value) -> parse(value)?.takeIf { it.accountKey == key } }

    fun get(context: Context, rpId: String, credentialId: ByteArray): PasskeyRecord? =
        parse(prefs(context).getString(accountKey(rpId, encodeB64url(credentialId)), null))

    fun contains(context: Context, rpId: String, credentialId: ByteArray): Boolean =
        prefs(context).contains(accountKey(rpId, encodeB64url(credentialId)))

    /**
     * Writes the records at once (commit, not apply): the wallet may hand off
     * to the provider, or the provider to the site, straight after.
     */
    fun put(context: Context, records: List<PasskeyRecord>): Boolean {
        if (records.isEmpty()) return true
        val editor = prefs(context).edit()
        for (record in records) editor.putString(record.accountKey, record.toJson().toString())
        return editor.commit()
    }

    /** Forgets one passkey and, for a local one, its Keystore key. Returns the record it removed. */
    fun delete(context: Context, rpId: String, credentialId: ByteArray): PasskeyRecord? {
        val key = accountKey(rpId, encodeB64url(credentialId))
        val store = prefs(context)
        val record = parse(store.getString(key, null))
        if (record != null && record.keyRef.isNotEmpty()) {
            try {
                val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
                if (keyStore.containsAlias(record.keyRef)) keyStore.deleteEntry(record.keyRef)
            } catch (_: Exception) {
                // The record still goes: a key nothing names can never be used.
            }
        }
        store.edit().remove(key).commit()
        return record
    }

    /** Unpadded base64url, the encoding of every id and handle in a record. */
    fun encodeB64url(bytes: ByteArray): String =
        Base64.encodeToString(bytes, Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING)

    /** Accepts base64url or standard base64, padded or not; null when the string is neither. */
    fun decodeB64url(str: String): ByteArray? = try {
        Base64.decode(
            str.trim().replace('+', '-').replace('/', '_').trimEnd('='),
            Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING
        )
    } catch (_: IllegalArgumentException) {
        null
    }

    /** The same bytes in unpadded base64url; empty when the string is empty or not base64. */
    fun normaliseB64url(str: String): String =
        if (str.isEmpty()) "" else decodeB64url(str)?.let { encodeB64url(it) } ?: ""
}

/**
 * The website passkey root: the one secret the wallet hands the provider so
 * it can derive synced passkeys. The wallet writes it (NativeKeysModule
 * setPasskeyRoot) and the provider reads it, both through this object.
 *
 * Wrapped by a non-exportable Keystore AES-GCM key with no user
 * authentication: the provider reads it before it shows its own biometric
 * prompt, and the wrap keeps the root out of the prefs file in the clear.
 *
 * Layout: prefs [ROOT_PREFS], key [ROOT_PREF_KEY], value base64(iv(12) || AES-GCM(root) || tag).
 */
object PasskeyRootStore {
    const val ROOT_PREFS = "org.privasys.wallet.passkey-root"
    const val ROOT_PREF_KEY = "root"
    const val WRAP_KEY_ALIAS = "org.privasys.wallet.passkey-root-wrap"
    private const val GCM_IV_BYTES = 12
    private const val GCM_TAG_BITS = 128

    private fun prefs(context: Context): SharedPreferences =
        context.applicationContext.getSharedPreferences(ROOT_PREFS, Context.MODE_PRIVATE)

    private fun keyStore(): KeyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    fun exists(context: Context): Boolean = prefs(context).contains(ROOT_PREF_KEY)

    /** The 32-byte root, or null when the wallet has none (no seed yet, or wiped). The caller wipes it after use. */
    fun read(context: Context): ByteArray? = try {
        val blob = prefs(context).getString(ROOT_PREF_KEY, null)?.let { Base64.decode(it, Base64.NO_WRAP) }
        val key = keyStore().getKey(WRAP_KEY_ALIAS, null) as? SecretKey
        if (blob == null || key == null || blob.size <= GCM_IV_BYTES) {
            null
        } else {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(GCM_TAG_BITS, blob, 0, GCM_IV_BYTES))
            cipher.doFinal(blob, GCM_IV_BYTES, blob.size - GCM_IV_BYTES).takeIf { it.size == 32 }
        }
    } catch (_: Exception) {
        // A missing or unreadable root means "no synced passkeys here", never a crash in the picker.
        null
    }

    /** Stores the 32-byte root, replacing any other. The caller wipes its copy. */
    fun write(context: Context, root: ByteArray) {
        require(root.size == 32) { "the passkey root must be 32 bytes" }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        // The Keystore picks the IV (randomised encryption), so it is read back from the cipher.
        cipher.init(Cipher.ENCRYPT_MODE, wrapKey())
        val iv = cipher.iv
        check(iv.size == GCM_IV_BYTES) { "unexpected GCM IV length" }
        val blob = iv + cipher.doFinal(root)
        // commit, not apply: the wallet may hand off to the provider straight after.
        prefs(context).edit().putString(ROOT_PREF_KEY, Base64.encodeToString(blob, Base64.NO_WRAP)).commit()
    }

    /** Forgets the root and its wrapping key. */
    fun clear(context: Context) {
        prefs(context).edit().remove(ROOT_PREF_KEY).commit()
        val keyStore = keyStore()
        if (keyStore.containsAlias(WRAP_KEY_ALIAS)) keyStore.deleteEntry(WRAP_KEY_ALIAS)
    }

    private fun wrapKey(): SecretKey {
        (keyStore().getKey(WRAP_KEY_ALIAS, null) as? SecretKey)?.let { return it }
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        generator.init(
            KeyGenParameterSpec.Builder(
                WRAP_KEY_ALIAS,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build()
        )
        return generator.generateKey()
    }
}
