// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

package org.privasys.wallet.passkey

import java.math.BigInteger
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The synced passkey derivation against the vector the wallet's
 * src/__tests__/website-passkeys.test.ts and the iOS extension's
 * SyncedPasskeyDerivationTests use: change them only together.
 */
class SyncedPasskeyDerivationTest {
    private fun hex(b: ByteArray) = b.joinToString("") { "%02x".format(it) }
    private fun range(from: Int, to: Int) = ByteArray(to - from + 1) { (from + it).toByte() }

    private val seed = range(0x00, 0x1f)
    private val r = range(0xa0, 0xaf)
    private val rpId = "example.com"

    private val expectedRoot = "dbf48f5caf769655c82494e38ee824617874a623539f5b33640abe1cdb9dedf5"
    private val expectedScalar = "9c69d00194d9cd3bee2b12c2ab4be00f72f6e23b7ca186c39d0d3f52cb3caf54"
    private val expectedPublicKey = "04685fddec15bcd5babcb8be6b181a43964279b8f9cc63a7620f9f5b9fdcd0094a" +
        "3c2506a8b0a00426b39c47475b61423a3074a0f9092735b9b868c26571c48556"

    /**
     * The root is derived by the wallet's JavaScript, not by the provider;
     * computing it here checks the vector end to end, and the HKDF with an
     * empty salt as well.
     */
    private fun root(): ByteArray = SyncedPasskeyDerivation.hkdfSha256(
        ikm = seed, salt = ByteArray(0),
        info = "privasys-website-passkeys/v1".toByteArray(), length = 32
    )

    @Test
    fun rootMatchesTheVector() {
        assertEquals(expectedRoot, hex(root()))
    }

    @Test
    fun scalarMatchesTheVector() {
        assertEquals(expectedScalar, hex(SyncedPasskeyDerivation.derive(root(), r, rpId).scalar))
        assertEquals(expectedScalar, hex(SyncedPasskeyDerivation.deriveScalar(root(), r, rpId)))
    }

    @Test
    fun publicKeyMatchesTheVector() {
        assertEquals(expectedPublicKey, hex(SyncedPasskeyDerivation.derive(root(), r, rpId).publicKey))
    }

    @Test
    fun anotherSiteGetsAnotherKey() {
        assertNotEquals(expectedScalar, hex(SyncedPasskeyDerivation.deriveScalar(root(), r, "example.org")))
    }

    @Test
    fun aDerSignatureVerifiesAgainstTheDerivedKey() {
        val key = SyncedPasskeyDerivation.derive(root(), r, rpId)
        val x = BigInteger(1, key.rawPublicKey.copyOfRange(0, 32))
        val y = BigInteger(1, key.rawPublicKey.copyOfRange(32, 64))
        assertTrue(SyncedPasskeyDerivation.isOnCurve(x, y))

        val message = "authData || clientDataHash".toByteArray()
        val der = Signature.getInstance("SHA256withECDSA").run {
            initSign(SyncedPasskeyDerivation.privateKeyFor(key.scalar))
            update(message)
            sign()
        }
        assertEquals(0x30.toByte(), der[0])

        val params = AlgorithmParameters.getInstance("EC").apply { init(ECGenParameterSpec("secp256r1")) }
        val publicKey = KeyFactory.getInstance("EC").generatePublic(
            ECPublicKeySpec(ECPoint(x, y), params.getParameterSpec(ECParameterSpec::class.java))
        )
        val verified = Signature.getInstance("SHA256withECDSA").run {
            initVerify(publicKey)
            update(message)
            verify(der)
        }
        assertTrue(verified)
    }

    @Test
    fun credentialIdKindsTellApart() {
        assertTrue(SyncedPasskeyDerivation.isSyncedCredentialId(byteArrayOf(SyncedPasskeyDerivation.SYNCED_ID_VERSION) + r))
        assertFalse(SyncedPasskeyDerivation.isSyncedCredentialId(ByteArray(32)))
    }
}
