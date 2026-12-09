// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

package org.privasys.nativeratls

import expo.modules.kotlin.modules.Module
import expo.modules.kotlin.modules.ModuleDefinition
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking

class NativeRaTlsModule : Module() {
    override fun definition() = ModuleDefinition {
        Name("NativeRaTls")

        // Synchronous: cryptographic operations are short and local.
        // Persisted X-Wing keys go to the Keystore-wrapped store here and never
        // reach JavaScript (XWingKeyStore).
        Function("crypto") { request: String ->
            XWingKeyStore.refused(request) ?: run {
                val context = appContext.reactContext ?: throw IllegalStateException("no context")
                XWingKeyStore.afterCall(context, request, NativeRaTlsBridge.nativeCrypto(request))
            }
        }

        // At start-up: the unexpired persisted X-Wing keys back into the library.
        Function("cryptoRestore") {
            val context = appContext.reactContext ?: throw IllegalStateException("no context")
            XWingKeyStore.restoreAll(context)
        }

        AsyncFunction("inspect") { host: String, port: Int, caCertPath: String? ->
            runBlocking(Dispatchers.IO) {
                NativeRaTlsBridge.nativeInspect(host, port, caCertPath)
            }
        }

        AsyncFunction("verify") { host: String, port: Int, caCertPath: String?, policyJson: String ->
            runBlocking(Dispatchers.IO) {
                NativeRaTlsBridge.nativeVerify(host, port, caCertPath, policyJson)
            }
        }

        // Arg order matches the JS surface (native-ratls/src/index.ts): the TS
        // `post`/`request` pass headers before caCertPath, so the bridge call
        // re-orders them to the FFI (ca, path, body, headers) shape.
        AsyncFunction("post") { host: String, port: Int, path: String, body: String, headersJson: String?, caCertPath: String? ->
            runBlocking(Dispatchers.IO) {
                NativeRaTlsBridge.nativePost(host, port, caCertPath, path, body, headersJson)
            }
        }

        AsyncFunction("request") { method: String, host: String, port: Int, path: String, body: String, headersJson: String?, caCertPath: String? ->
            runBlocking(Dispatchers.IO) {
                NativeRaTlsBridge.nativeRequest(method, host, port, caCertPath, path, body, headersJson)
            }
        }

        // `request` with connection options (JSON: attestation and trust).
        AsyncFunction("requestWith") { method: String, host: String, port: Int, path: String, body: String, headersJson: String?, caCertPath: String?, optionsJson: String? ->
            runBlocking(Dispatchers.IO) {
                NativeRaTlsBridge.nativeRequestWith(method, host, port, caCertPath, path, body, headersJson, optionsJson)
            }
        }

        // requestWith, with the body as bytes (a JS Uint8Array) so a binary body
        // arrives intact. Resolves {status, body} or {error}.
        AsyncFunction("requestBytes") { method: String, host: String, port: Int, path: String, body: String, headersJson: String?, caCertPath: String?, optionsJson: String? ->
            runBlocking(Dispatchers.IO) {
                val r = NativeRaTlsBridge.nativeRequestBytes(method, host, port, caCertPath, path, body, headersJson, optionsJson)
                val error = r[2] as String?
                if (error != null) {
                    mapOf<String, Any?>("error" to error)
                } else {
                    mapOf<String, Any?>("status" to (r[0] as Int), "body" to (r[1] as ByteArray? ?: ByteArray(0)))
                }
            }
        }
    }
}
