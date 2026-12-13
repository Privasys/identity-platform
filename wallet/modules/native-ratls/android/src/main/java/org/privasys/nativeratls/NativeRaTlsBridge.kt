// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

package org.privasys.nativeratls

/** JNI bridge to the Rust ratls_mobile FFI. */
internal object NativeRaTlsBridge {
    init {
        System.loadLibrary("ratls_jni")
    }

    @JvmStatic
    external fun nativeInspect(host: String, port: Int, caCertPath: String?): String

    @JvmStatic
    external fun nativeVerify(host: String, port: Int, caCertPath: String?, policyJson: String): String

    /** A relayed SGX quote, verified by the attestation servers: JSON request, JSON answer. */
    @JvmStatic
    external fun nativeVerifyQuote(request: String): String

    @JvmStatic
    external fun nativePost(
        host: String, port: Int, caCertPath: String?,
        path: String, body: String, headersJson: String?
    ): String

    @JvmStatic
    external fun nativeRequest(
        method: String, host: String, port: Int, caCertPath: String?,
        path: String, body: String, headersJson: String?
    ): String

    @JvmStatic
    external fun nativeRequestWith(
        method: String, host: String, port: Int, caCertPath: String?,
        path: String, body: String, headersJson: String?, optionsJson: String?
    ): String

    /** One cryptographic operation: JSON request, JSON answer. */
    @JvmStatic
    external fun nativeCrypto(request: String): String

    /** The glue's own entry for persisted X-Wing keys. Never reaches JavaScript. */
    @JvmStatic
    external fun nativeCryptoKeystore(request: String): String

    /** [status: Int, body: ByteArray?, error: String?]: the body as raw bytes. */
    @JvmStatic
    external fun nativeRequestBytes(
        method: String, host: String, port: Int, caCertPath: String?,
        path: String, body: String, headersJson: String?, optionsJson: String?
    ): Array<Any?>
}
