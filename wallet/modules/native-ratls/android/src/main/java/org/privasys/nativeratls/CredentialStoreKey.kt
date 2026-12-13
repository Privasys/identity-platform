// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

package org.privasys.nativeratls

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import android.util.Log
import org.json.JSONObject
import java.io.File
import java.security.KeyStore
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * The credential store's AES-256-GCM key (verifier credentials, F5), kept as
 * a file in the app's no-backup directory, encrypted with an AES-256-GCM key
 * in the Android Keystore (StrongBox where the phone has it) that is not
 * exportable and NOT bound to user authentication (the store is read in the
 * background). The key goes from that file to the library's glue-only entry
 * (ratls_crypto_keystore) and nowhere else: JavaScript seals and opens by
 * alias through ratls_crypto and never holds the key, nor any keystore answer.
 *
 * open() tells the states apart, and only the last one wipes anything:
 * - a key put back from the file: "ready";
 * - no file yet: a new key, "new";
 * - anything that is not known to be permanent (the Keystore busy, an
 *   unknown error): an error with kind "key_unavailable", nothing touched;
 * - the Keystore says its key is permanently invalidated, or the file this
 *   code wrote no longer opens or its wrapping key is gone: "reset", a new
 *   key made once, and the caller discards the store's files and holder keys.
 */
internal object CredentialStoreKey {
    /** The library alias JavaScript seals and opens with. */
    const val ALIAS = "privasys.credential-store"
    private const val WRAP_ALIAS = "org.privasys.wallet.credential-store-wrap"
    private const val FILE = "credential-store.key"
    private const val AAD = "privasys-credential-store-key/v1"
    private const val GCM_TAG_BITS = 128
    private const val IV_LEN = 12
    private const val TAG = "CredentialStoreKey"

    private const val UNAVAILABLE =
        "{\"error\":\"the credential store key is not available now\",\"kind\":\"key_unavailable\"}"

    private fun state(s: String) = "{\"ok\":{\"state\":\"$s\"}}"

    private fun file(context: Context) = File(context.noBackupFilesDir, FILE)

    private fun keystore(req: JSONObject): JSONObject? = try {
        JSONObject(NativeRaTlsBridge.nativeCryptoKeystore(req.toString())).optJSONObject("ok")
    } catch (_: Exception) {
        null
    }

    private fun androidKeyStore(): KeyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    private fun existingWrapKey(): SecretKey? = (androidKeyStore().getEntry(WRAP_ALIAS, null) as? KeyStore.SecretKeyEntry)?.secretKey

    private fun newWrapKey(): SecretKey {
        fun generate(strongBox: Boolean): SecretKey {
            val spec = KeyGenParameterSpec.Builder(WRAP_ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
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

    /** Make a new store key, keep it wrapped, load it. False on failure (nothing left loaded). */
    private fun makeNew(context: Context): Boolean {
        keystore(JSONObject().put("op", "aes256gcm_key_delete").put("alias", ALIAS))
        val ok = keystore(JSONObject().put("op", "aes256gcm_key_new").put("alias", ALIAS)) ?: return false
        val hex = ok.optString("store_key", "")
        return try {
            androidKeyStore().deleteEntry(WRAP_ALIAS)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding").apply {
                init(Cipher.ENCRYPT_MODE, newWrapKey())
                updateAAD(AAD.toByteArray())
            }
            val ct = cipher.doFinal(hex.toByteArray())
            val tmp = File(context.noBackupFilesDir, "$FILE.tmp")
            tmp.writeBytes(cipher.iv + ct)
            if (!tmp.renameTo(file(context))) throw IllegalStateException("rename")
            true
        } catch (e: Exception) {
            Log.w(TAG, "the store key could not be kept: ${e.javaClass.simpleName}")
            keystore(JSONObject().put("op", "aes256gcm_key_delete").put("alias", ALIAS))
            false
        }
    }

    /** Load the store key into the library (see the object's comment). */
    fun open(context: Context): String {
        val f = file(context)
        if (!f.exists()) return if (makeNew(context)) state("new") else UNAVAILABLE
        val hex: String = try {
            val wrap = existingWrapKey()
                ?: return if (makeNew(context)) state("reset") else UNAVAILABLE // the file is ours; its key is gone
            val raw = f.readBytes()
            if (raw.size <= IV_LEN) return if (makeNew(context)) state("reset") else UNAVAILABLE
            val cipher = Cipher.getInstance("AES/GCM/NoPadding").apply {
                init(Cipher.DECRYPT_MODE, wrap, GCMParameterSpec(GCM_TAG_BITS, raw, 0, IV_LEN))
                updateAAD(AAD.toByteArray())
            }
            String(cipher.doFinal(raw, IV_LEN, raw.size - IV_LEN))
        } catch (_: KeyPermanentlyInvalidatedException) {
            return if (makeNew(context)) state("reset") else UNAVAILABLE
        } catch (_: AEADBadTagException) {
            // The file this code wrote does not open under its own key: corrupt.
            return if (makeNew(context)) state("reset") else UNAVAILABLE
        } catch (e: Exception) {
            // Not known to be permanent: touch nothing, the caller retries later.
            Log.w(TAG, "the store key is not available: ${e.javaClass.simpleName}")
            return UNAVAILABLE
        }
        if (hex.length != 64 || !hex.all { it in "0123456789abcdef" }) {
            return if (makeNew(context)) state("reset") else UNAVAILABLE
        }
        // A refused restore means the library holds the alias already (JavaScript
        // restarted, the process did not): the key is loaded either way.
        keystore(JSONObject().put("op", "aes256gcm_key_restore").put("alias", ALIAS).put("key", hex))
        return state("ready")
    }

    /** Delete the store key everywhere (wiping the wallet). */
    fun delete(context: Context): String {
        keystore(JSONObject().put("op", "aes256gcm_key_delete").put("alias", ALIAS))
        return try {
            file(context).delete()
            androidKeyStore().deleteEntry(WRAP_ALIAS)
            "{\"ok\":{\"deleted\":true}}"
        } catch (_: Exception) {
            UNAVAILABLE
        }
    }
}
