// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

package org.privasys.nativeratls

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import org.json.JSONObject
import java.io.File
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Short-lived X-Wing private keys that must outlive the process (the push
 * keys of the HPKE design). Each is encrypted with an AES-256-GCM key that
 * lives in the Android Keystore (StrongBox where the phone has it), is not
 * exportable and needs no user authentication (a push is opened in the
 * background), with the key's handle as associated data: a file renamed or
 * copied to another handle does not open. The files are in the app's
 * no-backup directory, so they never reach a backup; and without the
 * Keystore key they open nowhere else.
 *
 * The library decides what reaches JavaScript, not this file: the app's
 * entry (ratls_crypto) never returns or takes a private key, whatever the
 * request says, and persisted keys come only from the glue's own entry
 * (ratls_crypto_keystore), which JavaScript can't call. This file never reads
 * JavaScript's request: it reads only the library's answers.
 *
 * A static key (the wallet's push keys, the one exception to the one-day
 * life) is stored marked as such, with its use; only those skip the expiry
 * checks at restore, and the library lets them open only their use's
 * messages.
 */
internal object XWingKeyStore {
    private const val ALIAS = "org.privasys.wallet.xwing-wrap"
    private const val DIR = "xwing-keys"
    private const val GCM_TAG_BITS = 128
    private const val IV_LEN = 12

    /** The longest a key may live (the library's own bound): one day. */
    private const val MAX_TTL = 86_400L

    private fun dir(context: Context): File = File(context.noBackupFilesDir, DIR).apply { mkdirs() }

    private fun isHandle(h: String) = h.length == 32 && h.all { it in "0123456789abcdef" }

    private fun file(context: Context, handle: String): File? =
        if (isHandle(handle)) File(dir(context), handle) else null

    /** The library's answer's `ok` object, or null. */
    private fun ok(response: String): JSONObject? = try {
        JSONObject(response).optJSONObject("ok")
    } catch (_: Exception) {
        null
    }

    /**
     * The app's crypto call. JavaScript's request goes to the library unread;
     * afterwards the stored copy of a key the library says it forgot or swept
     * is deleted.
     */
    fun crypto(context: Context, request: String): String {
        val response = NativeRaTlsBridge.nativeCrypto(request)
        val ok = ok(response) ?: return response
        if (ok.has("forgotten")) file(context, ok.optString("handle", ""))?.delete()
        ok.optJSONArray("removed")?.let { removed ->
            for (i in 0 until removed.length()) file(context, removed.optString(i))?.delete()
            deleteExpired(context)
        }
        return response
    }

    /**
     * A new key kept on this device for [ttl] seconds (at most a day): its
     * handle, public key and expiry, as JSON. The private key goes from the
     * library to the Keystore-wrapped file, never to JavaScript.
     */
    fun newPersisted(context: Context, ttl: Int): String {
        if (ttl <= 0) return "{\"error\":\"ttl must be positive\"}"
        val response = NativeRaTlsBridge.nativeCryptoKeystore(
            JSONObject().put("op", "xwing_key_new_persisted").put("ttl_s", ttl).toString()
        )
        val ok = ok(response) ?: return response
        val handle = ok.optString("handle", "")
        val sk = ok.optString("store_sk", "")
        val expiresAt = ok.optLong("expires_at", 0)
        if (!isHandle(handle) || sk.isEmpty() || !save(context, handle, JSONObject().put("sk", sk).put("expires_at", expiresAt))) {
            NativeRaTlsBridge.nativeCrypto(JSONObject().put("op", "xwing_key_forget").put("handle", handle).toString())
            return "{\"error\":\"the key could not be kept on this device\"}"
        }
        return JSONObject().put(
            "ok",
            JSONObject().put("handle", handle).put("pk", ok.optString("pk")).put("expires_at", expiresAt),
        ).toString()
    }

    /**
     * A new static key for [use] ("notify"), kept on this device until it is
     * forgotten: its handle and public key, as JSON. The private key goes from
     * the library to the Keystore-wrapped file, never to JavaScript.
     */
    fun newStatic(context: Context, use: String): String {
        val response = NativeRaTlsBridge.nativeCryptoKeystore(
            JSONObject().put("op", "xwing_key_new_static").put("use", use).toString()
        )
        val ok = ok(response) ?: return response
        val handle = ok.optString("handle", "")
        val sk = ok.optString("store_sk", "")
        val keptUse = ok.optString("use", "")
        if (!isHandle(handle) || sk.isEmpty() || keptUse.isEmpty() ||
            !save(context, handle, JSONObject().put("sk", sk).put("static", true).put("use", keptUse))
        ) {
            NativeRaTlsBridge.nativeCrypto(JSONObject().put("op", "xwing_key_forget").put("handle", handle).toString())
            return "{\"error\":\"the key could not be kept on this device\"}"
        }
        return JSONObject().put(
            "ok",
            JSONObject().put("handle", handle).put("pk", ok.optString("pk")).put("use", keptUse),
        ).toString()
    }

    /**
     * Give every stored key back to the library and delete the expired ones
     * and those that do not open. Returns how many were restored.
     *
     * A refused restore deletes nothing: the library refuses a key it still
     * holds, which happens when JavaScript restarts and the process does not
     * (an over-the-air update), and deleting there would lose the key at the
     * next restart. A stored copy the library can't use stays until its
     * expiry, at most a day; one claiming to live longer than a day is not
     * ours and is deleted. A static copy (marked by this file when it was
     * stored) has no expiry: it goes back through the library's static
     * restore, and stays until it is forgotten.
     */
    fun restoreAll(context: Context): Int {
        var restored = 0
        val now = System.currentTimeMillis() / 1000
        for (f in dir(context).listFiles() ?: emptyArray()) {
            val entry = load(f)
            val sk = entry?.optString("sk", "") ?: ""
            if (entry == null || sk.isEmpty()) {
                f.delete()
                continue
            }
            val req = if (entry.optBoolean("static", false)) {
                val use = entry.optString("use", "")
                if (use.isEmpty()) {
                    f.delete()
                    continue
                }
                JSONObject().put("op", "xwing_key_restore_static").put("handle", f.name).put("sk", sk).put("use", use)
            } else {
                val expiresAt = entry.optLong("expires_at", 0)
                if (expiresAt <= now || expiresAt > now + MAX_TTL) {
                    f.delete()
                    continue
                }
                JSONObject().put("op", "xwing_key_restore").put("handle", f.name).put("sk", sk).put("expires_at", expiresAt)
            }
            if (ok(NativeRaTlsBridge.nativeCryptoKeystore(req.toString())) != null) restored++
        }
        return restored
    }

    private fun wrapKey(): SecretKey {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (ks.getEntry(ALIAS, null) as? KeyStore.SecretKeyEntry)?.let { return it.secretKey }
        fun generate(strongBox: Boolean): SecretKey {
            val spec = KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .setUserAuthenticationRequired(false)
                .apply { if (strongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) setIsStrongBoxBacked(true) }
                .build()
            return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").run {
                init(spec)
                generateKey()
            }
        }
        return try {
            generate(strongBox = true)
        } catch (_: StrongBoxUnavailableException) {
            generate(strongBox = false)
        }
    }

    /** Wrap [entry] into the file for [handle]. Internal for the device test. */
    internal fun save(context: Context, handle: String, entry: JSONObject): Boolean = try {
        val f = file(context, handle) ?: return false
        val cipher = Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(Cipher.ENCRYPT_MODE, wrapKey())
            updateAAD(handle.toByteArray())
        }
        val ct = cipher.doFinal(entry.toString().toByteArray())
        f.writeBytes(cipher.iv + ct)
        true
    } catch (_: Exception) {
        false
    }

    /** The entry in [f], opened with its own name as the handle; null if it does not open. */
    private fun load(f: File): JSONObject? = try {
        if (!isHandle(f.name)) {
            null
        } else {
            val raw = f.readBytes()
            val cipher = Cipher.getInstance("AES/GCM/NoPadding").apply {
                init(Cipher.DECRYPT_MODE, wrapKey(), GCMParameterSpec(GCM_TAG_BITS, raw, 0, IV_LEN))
                updateAAD(f.name.toByteArray())
            }
            JSONObject(String(cipher.doFinal(raw, IV_LEN, raw.size - IV_LEN)))
        }
    } catch (_: Exception) {
        null
    }

    private fun deleteExpired(context: Context) {
        val now = System.currentTimeMillis() / 1000
        for (f in dir(context).listFiles() ?: emptyArray()) {
            val e = load(f)
            if (e == null) {
                f.delete()
            } else if (!e.optBoolean("static", false) && e.optLong("expires_at", 0) <= now) {
                f.delete()
            }
        }
    }
}
