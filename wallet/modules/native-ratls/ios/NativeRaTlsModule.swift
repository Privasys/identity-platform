// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

import ExpoModulesCore
import NativeRaTlsC

public class NativeRaTlsModule: Module {
    /// The options every inspection runs with: the hybrid post-quantum key
    /// exchange, required, as every other connection the module makes.
    static let inspectOptions = "{\"key_exchange\":\"require_hybrid\"}"

    public func definition() -> ModuleDefinition {
        Name("NativeRaTls")

        // WebSockets on URLSession (WebSockets.swift): TLS 1.3, which React
        // Native's own iOS WebSocket cannot do.
        Events("onWebSocket")

        OnCreate {
            WebSockets.shared.emit = { [weak self] event in
                self?.sendEvent("onWebSocket", event)
            }
        }

        Function("wsOpen") { (url: String) -> Int in
            WebSockets.shared.open(url)
        }

        Function("wsSend") { (id: Int, text: String) in
            WebSockets.shared.sendText(id, text)
        }

        Function("wsClose") { (id: Int) in
            WebSockets.shared.close(id)
        }

        // Inspecting reaches an enclave like every other call, so it requires
        // the hybrid post-quantum key exchange too. Fixed here, below
        // JavaScript: no caller can ask for less (ra-tls-clients v1.3.0).
        AsyncFunction("inspect") { (host: String, port: Int, caCertPath: String?) -> String in
            return await withCheckedContinuation { continuation in
                DispatchQueue.global(qos: .userInitiated).async {
                    let result = host.withCString { hostPtr in
                        Self.inspectOptions.withCString { optionsPtr in
                            if let path = caCertPath {
                                return path.withCString { pathPtr in
                                    ratls_inspect_with(hostPtr, UInt16(port), pathPtr, optionsPtr)
                                }
                            } else {
                                return ratls_inspect_with(hostPtr, UInt16(port), nil, optionsPtr)
                            }
                        }
                    }

                    guard let result else {
                        continuation.resume(returning: "{\"error\":\"FFI returned null\"}")
                        return
                    }

                    let json = String(cString: result)
                    ratls_free_string(result)
                    continuation.resume(returning: json)
                }
            }
        }

        AsyncFunction("verify") { (host: String, port: Int, caCertPath: String?, policyJson: String) -> String in
            return await withCheckedContinuation { continuation in
                DispatchQueue.global(qos: .userInitiated).async {
                    let result = host.withCString { hostPtr in
                        policyJson.withCString { policyPtr in
                            if let path = caCertPath {
                                return path.withCString { pathPtr in
                                    ratls_verify(hostPtr, UInt16(port), pathPtr, policyPtr)
                                }
                            } else {
                                return ratls_verify(hostPtr, UInt16(port), nil, policyPtr)
                            }
                        }
                    }

                    guard let result else {
                        continuation.resume(returning: "{\"error\":\"FFI returned null\"}")
                        return
                    }

                    let json = String(cString: result)
                    ratls_free_string(result)
                    continuation.resume(returning: json)
                }
            }
        }

        // A quote relayed without a connection (a vault's identity), verified
        // by the attestation servers as verify() does. What its report_data
        // binds is checked in JavaScript.
        AsyncFunction("verifyQuote") { (requestJson: String) -> String in
            return await withCheckedContinuation { continuation in
                DispatchQueue.global(qos: .userInitiated).async {
                    let result = requestJson.withCString { ratls_verify_quote($0) }
                    guard let result else {
                        continuation.resume(returning: "{\"error\":\"FFI returned null\"}")
                        return
                    }
                    let json = String(cString: result)
                    ratls_free_string(result)
                    continuation.resume(returning: json)
                }
            }
        }

        AsyncFunction("post") { (host: String, port: Int, path: String, body: String, headersJson: String?, caCertPath: String?) -> String in
            return await withCheckedContinuation { continuation in
                DispatchQueue.global(qos: .userInitiated).async {
                    let result = host.withCString { hostPtr in
                        path.withCString { pathPtr in
                            body.withCString { bodyPtr in
                                // Resolve the optional CA path and headers-JSON to
                                // C pointers (or NULL) before the single FFI call.
                                func call(_ caPtr: UnsafePointer<CChar>?) -> UnsafeMutablePointer<CChar>? {
                                    if let headersJson {
                                        return headersJson.withCString { hPtr in
                                            ratls_post(hostPtr, UInt16(port), caPtr, pathPtr, bodyPtr, hPtr)
                                        }
                                    }
                                    return ratls_post(hostPtr, UInt16(port), caPtr, pathPtr, bodyPtr, nil)
                                }
                                if let caPath = caCertPath {
                                    return caPath.withCString { caPtr in call(caPtr) }
                                } else {
                                    return call(nil)
                                }
                            }
                        }
                    }

                    guard let result else {
                        continuation.resume(returning: "{\"error\":\"FFI returned null\"}")
                        return
                    }

                    let json = String(cString: result)
                    ratls_free_string(result)
                    continuation.resume(returning: json)
                }
            }
        }

        // Method-generic RA-TLS request (GET, POST, PUT, DELETE, ...).
        // An empty body sends no body (correct for GET/DELETE). Mirrors
        // `post`, calling the ratls_request FFI with an explicit method.
        AsyncFunction("request") { (method: String, host: String, port: Int, path: String, body: String, headersJson: String?, caCertPath: String?) -> String in
            return await withCheckedContinuation { continuation in
                DispatchQueue.global(qos: .userInitiated).async {
                    let result = method.withCString { methodPtr in
                        host.withCString { hostPtr in
                            path.withCString { pathPtr in
                                body.withCString { bodyPtr in
                                    func call(_ caPtr: UnsafePointer<CChar>?) -> UnsafeMutablePointer<CChar>? {
                                        if let headersJson {
                                            return headersJson.withCString { hPtr in
                                                ratls_request(methodPtr, hostPtr, UInt16(port), caPtr, pathPtr, bodyPtr, hPtr)
                                            }
                                        }
                                        return ratls_request(methodPtr, hostPtr, UInt16(port), caPtr, pathPtr, bodyPtr, nil)
                                    }
                                    if let caPath = caCertPath {
                                        return caPath.withCString { caPtr in call(caPtr) }
                                    } else {
                                        return call(nil)
                                    }
                                }
                            }
                        }
                    }

                    guard let result else {
                        continuation.resume(returning: "{\"error\":\"FFI returned null\"}")
                        return
                    }

                    let json = String(cString: result)
                    ratls_free_string(result)
                    continuation.resume(returning: json)
                }
            }
        }

        // `request` with connection options (JSON: attestation and trust), so a
        // host that is not an enclave can be reached over an ordinary
        // public-PKI TLS connection without an evidence exchange.
        AsyncFunction("requestWith") { (method: String, host: String, port: Int, path: String, body: String, headersJson: String?, caCertPath: String?, optionsJson: String?) -> String in
            return await withCheckedContinuation { continuation in
                DispatchQueue.global(qos: .userInitiated).async {
                    let result = method.withCString { methodPtr in
                        host.withCString { hostPtr in
                            path.withCString { pathPtr in
                                body.withCString { bodyPtr in
                                    func call(_ caPtr: UnsafePointer<CChar>?, _ hPtr: UnsafePointer<CChar>?) -> UnsafeMutablePointer<CChar>? {
                                        if let optionsJson {
                                            return optionsJson.withCString { oPtr in
                                                ratls_request_with(methodPtr, hostPtr, UInt16(port), caPtr, pathPtr, bodyPtr, hPtr, oPtr)
                                            }
                                        }
                                        return ratls_request_with(methodPtr, hostPtr, UInt16(port), caPtr, pathPtr, bodyPtr, hPtr, nil)
                                    }
                                    func withHeaders(_ caPtr: UnsafePointer<CChar>?) -> UnsafeMutablePointer<CChar>? {
                                        if let headersJson {
                                            return headersJson.withCString { hPtr in call(caPtr, hPtr) }
                                        }
                                        return call(caPtr, nil)
                                    }
                                    if let caPath = caCertPath {
                                        return caPath.withCString { caPtr in withHeaders(caPtr) }
                                    } else {
                                        return withHeaders(nil)
                                    }
                                }
                            }
                        }
                    }

                    guard let result else {
                        continuation.resume(returning: "{\"error\":\"FFI returned null\"}")
                        return
                    }

                    let json = String(cString: result)
                    ratls_free_string(result)
                    continuation.resume(returning: json)
                }
            }
        }

        // `requestWith`, with the response body as bytes (a JS Uint8Array)
        // rather than inside a JSON string, so a binary body arrives intact.
        // Resolves {status, body} or {error} (the same error JSON as a string).
        // Synchronous: cryptographic operations are short and local, and the
        // wallet's crypto module calls them where it computes.
        // The app's cryptography (ratls_crypto): never a private key in or out.
        Function("crypto") { (request: String) -> String in
            XWingKeyStore.crypto(request)
        }

        // An X-Wing key kept on this device (Keychain); only its handle,
        // public key and expiry come back.
        Function("cryptoNewPersistedKey") { (ttlSeconds: Int) -> String in
            XWingKeyStore.newPersisted(ttl: ttlSeconds)
        }

        // A static X-Wing key for one use ("notify": the wallet's push keys),
        // kept on this device until forgotten; only its handle and public key
        // come back.
        Function("cryptoNewStaticKey") { (use: String) -> String in
            XWingKeyStore.newStatic(use: use)
        }

        // At start-up: the kept X-Wing keys back into the library (unexpired
        // ones, and static ones).
        Function("cryptoRestore") { () -> Int in
            XWingKeyStore.restoreAll()
        }

        // The credential store's key into the library (verifier credentials).
        // JavaScript gets a state, never the key.
        Function("credentialStoreOpen") { () -> String in
            CredentialStoreKey.open()
        }

        Function("credentialStoreDelete") { () -> String in
            CredentialStoreKey.delete()
        }

        AsyncFunction("requestBytes") { (method: String, host: String, port: Int, path: String, body: String, headersJson: String?, caCertPath: String?, optionsJson: String?) -> [String: Any] in
            return await withCheckedContinuation { continuation in
                DispatchQueue.global(qos: .userInitiated).async {
                    let resp = method.withCString { methodPtr in
                        host.withCString { hostPtr in
                            path.withCString { pathPtr in
                                body.withCString { bodyPtr in
                                    func call(_ caPtr: UnsafePointer<CChar>?, _ hPtr: UnsafePointer<CChar>?) -> UnsafeMutablePointer<RatlsResponse>? {
                                        if let optionsJson {
                                            return optionsJson.withCString { oPtr in
                                                ratls_request_bytes(methodPtr, hostPtr, UInt16(port), caPtr, pathPtr, bodyPtr, hPtr, oPtr)
                                            }
                                        }
                                        return ratls_request_bytes(methodPtr, hostPtr, UInt16(port), caPtr, pathPtr, bodyPtr, hPtr, nil)
                                    }
                                    func withHeaders(_ caPtr: UnsafePointer<CChar>?) -> UnsafeMutablePointer<RatlsResponse>? {
                                        if let headersJson {
                                            return headersJson.withCString { hPtr in call(caPtr, hPtr) }
                                        }
                                        return call(caPtr, nil)
                                    }
                                    if let caPath = caCertPath {
                                        return caPath.withCString { caPtr in withHeaders(caPtr) }
                                    } else {
                                        return withHeaders(nil)
                                    }
                                }
                            }
                        }
                    }

                    guard let resp else {
                        continuation.resume(returning: ["error": "{\"error\":\"FFI returned null\"}"])
                        return
                    }
                    let r = resp.pointee
                    var out: [String: Any]
                    if let err = r.error {
                        out = ["error": String(cString: err)]
                    } else {
                        let bytes = r.body_len > 0 && r.body != nil ? Data(bytes: r.body, count: Int(r.body_len)) : Data()
                        out = ["status": Int(r.status), "body": bytes]
                    }
                    ratls_free_response(resp)
                    continuation.resume(returning: out)
                }
            }
        }
    }
}
