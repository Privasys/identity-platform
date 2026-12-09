// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

package org.privasys.nativeratls

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import org.json.JSONArray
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
 * background). The encrypted files are in the app's no-backup directory, so
 * they never reach a backup; and without the Keystore key they open nowhere
 * else. The key itself is handled here and in the Rust library only:
 * JavaScript never receives it.
 *
 * The crypto call passes through [afterCall]: a persisted new key is stored
 * and its `store_sk` stripped, a forgotten or swept key is deleted, and the
 * library's `xwing_key_restore` can't be called from JavaScript ([refused]).
 * [restoreAll] gives every unexpired stored key back to the library at start-up.
 */
internal object XWingKeyStore {
    private const val ALIAS = "org.privasys.wallet.xwing-wrap"
    private const val DIR = "xwing-keys"
    private const val GCM_TAG_BITS = 128

    private fun dir(context: Context): File = File(context.noBackupFilesDir, DIR).apply { mkdirs() }

    private fun file(context: Context, handle: String): File? =
        if (handle.length == 32 && handle.all { it in "0123456789abcdef" }) File(dir(context), handle) else null

    private fun opOf(request: String): String? = try {
        JSONObject(request).optString("op", null)
    } catch (_: Exception) {
        null
    }

    fun refused(request: String): String? =
        if (opOf(request) == "xwing_key_restore") "{\"error\":\"xwing_key_restore is not available here\"}" else null

    fun afterCall(context: Context, request: String, response: String): String {
        val top = try { JSONObject(response) } catch (_: Exception) { return response }
        val ok = top.optJSONObject("ok") ?: return response
        when (opOf(request)) {
            "xwing_key_new" -> {
                val sk = ok.optString("store_sk", "")
                if (sk.isEmpty()) return response
                ok.remove("store_sk")
                val handle = ok.optString("handle", "")
                if (!save(context, handle, sk, ok.optLong("expires_at", 0))) {
                    NativeRaTlsBridge.nativeCrypto(JSONObject().put("op", "xwing_key_forget").put("handle", handle).toString())
                    return "{\"error\":\"the key could not be kept on this device\"}"
                }
            }
            "xwing_key_forget" -> {
                val handle = try { JSONObject(request).optString("handle", "") } catch (_: Exception) { "" }
                file(context, handle)?.delete()
            }
            "xwing_key_sweep" -> {
                val removed: JSONArray = ok.optJSONArray("removed") ?: JSONArray()
                for (i in 0 until removed.length()) file(context, removed.optString(i))?.delete()
                deleteExpired(context)
            }
            else -> return response
        }
        return top.toString()
    }

    /** Give every unexpired stored key back to the library; delete the rest. */
    fun restoreAll(context: Context): Int {
        var restored = 0
        val now = System.currentTimeMillis() / 1000
        for (f in dir(context).listFiles() ?: emptyArray()) {
            val entry = load(f)
            if (entry == null || entry.optLong("expires_at", 0) <= now) {
                f.delete()
                continue
            }
            val req = JSONObject()
                .put("op", "xwing_key_restore")
                .put("handle", f.name)
                .put("sk", entry.getString("sk"))
                .put("expires_at", entry.getLong("expires_at"))
            if (NativeRaTlsBridge.nativeCrypto(req.toString()).startsWith("{\"ok\"")) restored++ else f.delete()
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

    private fun save(context: Context, handle: String, sk: String, expiresAt: Long): Boolean = try {
        val f = file(context, handle) ?: return false
        val cipher = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, wrapKey()) }
        val ct = cipher.doFinal(JSONObject().put("sk", sk).put("expires_at", expiresAt).toString().toByteArray())
        f.writeBytes(cipher.iv + ct)
        true
    } catch (_: Exception) {
        false
    }

    private fun load(f: File): JSONObject? = try {
        val raw = f.readBytes()
        val cipher = Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(Cipher.DECRYPT_MODE, wrapKey(), GCMParameterSpec(GCM_TAG_BITS, raw, 0, 12))
        }
        JSONObject(String(cipher.doFinal(raw, 12, raw.size - 12)))
    } catch (_: Exception) {
        null
    }

    private fun deleteExpired(context: Context) {
        val now = System.currentTimeMillis() / 1000
        for (f in dir(context).listFiles() ?: emptyArray()) {
            val e = load(f)
            if (e == null || e.optLong("expires_at", 0) <= now) f.delete()
        }
    }
}
