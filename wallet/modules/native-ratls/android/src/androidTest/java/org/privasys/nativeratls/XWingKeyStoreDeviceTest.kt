// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

package org.privasys.nativeratls

import android.content.Context
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File

/**
 * The key store against the real library and the real Android Keystore, on
 * an emulator. Losing the library's memory is done by asking the library
 * itself to forget a key (the app's entry, not the glue's), which leaves the
 * stored file alone, as a process ending does.
 */
@RunWith(AndroidJUnit4::class)
class XWingKeyStoreDeviceTest {
    private lateinit var context: Context
    private val info = hex("privasys-device-test/v1".toByteArray())
    private val aad = hex("test aad".toByteArray())
    private val message = hex("a message sealed to a key kept on the device".toByteArray())

    private val dir get() = File(context.noBackupFilesDir, "xwing-keys")

    @Before
    fun setUp() {
        context = InstrumentationRegistry.getInstrumentation().targetContext
        dir.deleteRecursively()
    }

    @After
    fun tearDown() {
        dir.deleteRecursively()
    }

    @Test
    fun aKeptKeyComesBackAfterTheLibraryLosesItAndStillOpens() {
        val (handle, pk) = newKept()
        val sealed = seal(pk)
        assertTrue("opens before", open(handle, sealed).has("ok"))

        libraryForgets(handle)
        assertTrue("the library no longer has it", open(handle, sealed).has("error"))
        assertTrue("the file is still there", File(dir, handle).exists())

        assertEquals(1, XWingKeyStore.restoreAll(context))
        assertEquals(message, open(handle, sealed).getJSONObject("ok").getString("pt"))
    }

    @Test
    fun restoringAgainWhileTheLibraryHoldsTheKeyKeepsTheStoredCopy() {
        // JavaScript restarting without the process (an over-the-air update)
        // restores again: the library refuses a key it holds, and the stored
        // copy must survive for the next real restart.
        val (handle, pk) = newKept()
        val sealed = seal(pk)
        assertEquals("already held", 0, XWingKeyStore.restoreAll(context))
        assertTrue(File(dir, handle).exists())

        libraryForgets(handle)
        assertEquals(1, XWingKeyStore.restoreAll(context))
        assertTrue(open(handle, sealed).has("ok"))
    }

    @Test
    fun forgettingThroughTheAppDeletesTheStoredCopy() {
        val (handle, pk) = newKept()
        val sealed = seal(pk)
        val forgot = XWingKeyStore.crypto(context, JSONObject().put("op", "xwing_key_forget").put("handle", handle).toString())
        assertTrue(JSONObject(forgot).has("ok"))
        assertFalse(File(dir, handle).exists())
        assertEquals(0, XWingKeyStore.restoreAll(context))
        assertTrue(open(handle, sealed).has("error"))
    }

    @Test
    fun aFileMovedToAnotherHandleDoesNotOpenAndIsDeleted() {
        // The handle is the wrap's associated data.
        val (handle, _) = newKept()
        libraryForgets(handle)
        val other = "0".repeat(32)
        File(dir, handle).renameTo(File(dir, other))
        assertEquals(0, XWingKeyStore.restoreAll(context))
        assertFalse(File(dir, other).exists())
    }

    @Test
    fun theStoredCopyIsWrappedNotPlain() {
        val (handle, _) = newKept()
        val raw = File(dir, handle).readBytes()
        val text = String(raw, Charsets.ISO_8859_1)
        assertFalse(text.contains("\"sk\""))
        assertFalse(text.contains("expires_at"))
        assertTrue("a backup never has it", dir.canonicalPath.startsWith(context.noBackupFilesDir.canonicalPath))
    }

    @Test
    fun theAppsEntryNeverMakesAKeptKeyNorHandsOutAPrivateKey() {
        val refused = JSONObject(NativeRaTlsBridge.nativeCrypto(JSONObject().put("op", "xwing_key_new_persisted").put("ttl_s", 60).toString()))
        assertTrue(refused.has("error"))
        val made = XWingKeyStore.newPersisted(context, 60)
        assertFalse(made, made.contains("store_sk"))
        assertFalse(made, made.contains("\"sk\""))
        JSONObject(made).optJSONObject("ok")?.optString("handle")?.let {
            XWingKeyStore.crypto(context, JSONObject().put("op", "xwing_key_forget").put("handle", it).toString())
        }
    }

    @Test
    fun aStaticPushKeyComesBackWithNoExpiryAndStillOpensPushes() {
        val (handle, pk) = newStatic()
        val notify = hex("privasys-notify/v2".toByteArray())
        val sealed = seal(pk, notify)
        libraryForgets(handle)
        assertEquals(1, XWingKeyStore.restoreAll(context))
        assertEquals(message, open(handle, sealed, notify).getJSONObject("ok").getString("pt"))
        // A sweep leaves it, and its file too.
        XWingKeyStore.crypto(context, JSONObject().put("op", "xwing_key_sweep").toString())
        assertTrue(File(dir, handle).exists())
        assertTrue(open(handle, sealed, notify).has("ok"))
    }

    @Test
    fun aStaticPushKeyRefusesEveryOtherUse() {
        val (handle, pk) = newStatic()
        for (other in listOf("privasys-device-pairing/v2", "privasys-notify/v1", "privasys-device-test/v1", "")) {
            val otherInfo = hex(other.toByteArray())
            assertTrue(other, open(handle, seal(pk, otherInfo), otherInfo).has("error"))
        }
    }

    @Test
    fun anOrdinaryCopyWithoutExpiryOrFarAheadIsStillDeleted() {
        // Only a copy the glue stored as static skips the expiry checks.
        val noExpiry = "c".repeat(32)
        val farAhead = "d".repeat(32)
        assertTrue(XWingKeyStore.save(context, noExpiry, JSONObject().put("sk", "00")))
        assertTrue(XWingKeyStore.save(context, farAhead, JSONObject().put("sk", "00").put("expires_at", Long.MAX_VALUE)))
        assertEquals(0, XWingKeyStore.restoreAll(context))
        assertFalse(File(dir, noExpiry).exists())
        assertFalse(File(dir, farAhead).exists())
    }

    // ── Helpers ──────────────────────────────────────────────────────────

    private fun newStatic(): Pair<String, String> {
        val made = XWingKeyStore.newStatic(context, "notify")
        assertFalse(made, made.contains("store_sk"))
        val ok = JSONObject(made).optJSONObject("ok")
        assertNotNull("newStatic: $made", ok)
        return ok!!.getString("handle") to ok.getString("pk")
    }

    private fun newKept(): Pair<String, String> {
        val made = XWingKeyStore.newPersisted(context, 600)
        val ok = JSONObject(made).optJSONObject("ok")
        assertNotNull("newPersisted: $made", ok)
        return ok!!.getString("handle") to ok.getString("pk")
    }

    private fun seal(pk: String, sealInfo: String = info): String {
        val r = raw(JSONObject().put("op", "xwing_seal").put("pk", pk).put("info", sealInfo).put("aad", aad).put("pt", message))
        return r.getJSONObject("ok").getString("sealed")
    }

    /** Open through the app's path (the glue), as JavaScript does. */
    private fun open(handle: String, sealed: String, openInfo: String = info): JSONObject = JSONObject(
        XWingKeyStore.crypto(
            context,
            JSONObject().put("op", "xwing_key_open").put("handle", handle).put("sealed", sealed)
                .put("info", openInfo).put("aad", aad).toString(),
        ),
    )

    /** The library forgets; the glue is not told, so the file stays. */
    private fun libraryForgets(handle: String) {
        val r = raw(JSONObject().put("op", "xwing_key_forget").put("handle", handle))
        assertNull("forget: $r", r.opt("error"))
    }

    /** The app's entry of the library, called directly. */
    private fun raw(req: JSONObject): JSONObject = JSONObject(NativeRaTlsBridge.nativeCrypto(req.toString()))

    private fun hex(b: ByteArray) = b.joinToString("") { "%02x".format(it) }
}
