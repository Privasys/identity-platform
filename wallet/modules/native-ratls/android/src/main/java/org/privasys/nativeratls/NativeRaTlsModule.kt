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
        // The app's cryptography (ratls_crypto): never a private key in or out.
        Function("crypto") { request: String ->
            val context = appContext.reactContext ?: throw IllegalStateException("no context")
            XWingKeyStore.crypto(context, request)
        }

        // An X-Wing key kept on this device (Keystore-wrapped, outside
        // backups); only its handle, public key and expiry come back.
        Function("cryptoNewPersistedKey") { ttlSeconds: Int ->
            val context = appContext.reactContext ?: throw IllegalStateException("no context")
            XWingKeyStore.newPersisted(context, ttlSeconds)
        }

        // A static X-Wing key for one use ("notify": the wallet's push keys),
        // kept on this device until forgotten; only its handle and public key
        // come back.
        Function("cryptoNewStaticKey") { use: String ->
            val context = appContext.reactContext ?: throw IllegalStateException("no context")
            XWingKeyStore.newStatic(context, use)
        }

        // At start-up: the kept X-Wing keys back into the library (unexpired
        // ones, and static ones).
        Function("cryptoRestore") {
            val context = appContext.reactContext ?: throw IllegalStateException("no context")
            XWingKeyStore.restoreAll(context)
        }

        // The credential store's key into the library (verifier credentials).
        // JavaScript gets a state, never the key.
        Function("credentialStoreOpen") {
            val context = appContext.reactContext ?: throw IllegalStateException("no context")
            CredentialStoreKey.open(context)
        }

        Function("credentialStoreDelete") {
            val context = appContext.reactContext ?: throw IllegalStateException("no context")
            CredentialStoreKey.delete(context)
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

        AsyncFunction("verifyQuote") { requestJson: String ->
            runBlocking(Dispatchers.IO) {
                NativeRaTlsBridge.nativeVerifyQuote(requestJson)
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
