// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

// JNI bridge: JVM strings ↔ C strings ↔ Rust FFI (ratls_mobile).

#include <jni.h>
#include <string.h>

// From ratls_mobile static library
extern char *ratls_inspect(const char *host, unsigned short port, const char *ca_cert_path);
/* ra-tls-clients v1.3.0: options_json {"key_exchange":"prefer"|"require_hybrid"}. */
extern char *ratls_inspect_with(const char *host, unsigned short port, const char *ca_cert_path,
                                const char *options_json);
extern char *ratls_verify(const char *host, unsigned short port, const char *ca_cert_path,
                          const char *policy_json);
extern char *ratls_post(const char *host, unsigned short port, const char *ca_cert_path,
                        const char *path, const char *body, const char *headers_json);
extern char *ratls_request(const char *method, const char *host, unsigned short port,
                           const char *ca_cert_path, const char *path, const char *body,
                           const char *headers_json);
/* options_json: {"attestation":"challenge"|"deterministic"|"none",
 *                "trust":"auto"|"fleet"|"public"}. NULL or "" is challenge mode
 * with automatic trust, matching ratls_request.
 *
 * Declared here because this file, unlike the iOS side, has no shared header to
 * include: every Rust symbol is an extern written out by hand, so a new one in
 * ra-tls-clients is invisible to the compiler until it is added. Omitting it
 * does not fail at link time, it fails at compile time under C99 with an
 * implicit-declaration error and a garbage int-to-pointer return. */
extern char *ratls_request_with(const char *method, const char *host, unsigned short port,
                                const char *ca_cert_path, const char *path, const char *body,
                                const char *headers_json, const char *options_json);
extern void ratls_free_string(char *ptr);

/* A response with its body as raw bytes (ra-tls-clients v0.15.0). */
typedef struct RatlsResponse {
    unsigned short status;
    unsigned char *body;
    size_t body_len;
    char *error;
} RatlsResponse;
extern RatlsResponse *ratls_request_bytes(const char *method, const char *host, unsigned short port,
                                          const char *ca_cert_path, const char *path, const char *body,
                                          const char *headers_json, const char *options_json);
extern void ratls_free_response(RatlsResponse *resp);
/* One cryptographic operation (ra-tls-clients v0.19.0). */
extern char *ratls_crypto(const char *request_json);
/* The platform glue's own entry: persisted X-Wing keys. Never reaches JS. */
extern char *ratls_crypto_keystore(const char *request_json);
/* A relayed SGX quote, verified by the attestation servers (ra-tls-clients v1.4.0). */
extern char *ratls_verify_quote(const char *request_json);

JNIEXPORT jstring JNICALL
Java_org_privasys_nativeratls_NativeRaTlsBridge_nativeVerifyQuote(
    JNIEnv *env, jclass clazz, jstring request) {
    const char *request_c = (*env)->GetStringUTFChars(env, request, NULL);
    if (!request_c) {
        /* Out of memory: the JVM has an OutOfMemoryError pending. */
        return (*env)->NewStringUTF(env, "{\"error\":\"out of memory\"}");
    }
    char *result = ratls_verify_quote(request_c);
    (*env)->ReleaseStringUTFChars(env, request, request_c);
    jstring json = (*env)->NewStringUTF(env, result ? result : "{\"error\":\"FFI returned null\"}");
    if (result) ratls_free_string(result);
    return json;
}

JNIEXPORT jstring JNICALL
Java_org_privasys_nativeratls_NativeRaTlsBridge_nativeCryptoKeystore(
    JNIEnv *env, jclass clazz, jstring request) {
    const char *request_c = (*env)->GetStringUTFChars(env, request, NULL);
    if (!request_c) {
        /* Out of memory: the JVM has an OutOfMemoryError pending. */
        return (*env)->NewStringUTF(env, "{\"error\":\"out of memory\"}");
    }
    char *result = ratls_crypto_keystore(request_c);
    (*env)->ReleaseStringUTFChars(env, request, request_c);
    jstring json = (*env)->NewStringUTF(env, result ? result : "{\"error\":\"FFI returned null\"}");
    if (result) ratls_free_string(result);
    return json;
}

JNIEXPORT jstring JNICALL
Java_org_privasys_nativeratls_NativeRaTlsBridge_nativeCrypto(
    JNIEnv *env, jclass clazz, jstring request) {
    const char *request_c = (*env)->GetStringUTFChars(env, request, NULL);
    if (!request_c) {
        /* Out of memory: the JVM has an OutOfMemoryError pending. */
        return (*env)->NewStringUTF(env, "{\"error\":\"out of memory\"}");
    }
    char *result = ratls_crypto(request_c);
    (*env)->ReleaseStringUTFChars(env, request, request_c);
    jstring json = (*env)->NewStringUTF(env, result ? result : "{\"error\":\"FFI returned null\"}");
    if (result) ratls_free_string(result);
    return json;
}

JNIEXPORT jstring JNICALL
Java_org_privasys_nativeratls_NativeRaTlsBridge_nativeInspect(
    JNIEnv *env, jclass clazz, jstring host, jint port, jstring ca_cert_path) {
    const char *host_c = (*env)->GetStringUTFChars(env, host, NULL);
    const char *ca_c = ca_cert_path ? (*env)->GetStringUTFChars(env, ca_cert_path, NULL) : NULL;

    /* Inspecting reaches an enclave like every other call, so it requires the
     * hybrid post-quantum key exchange too. Fixed here, below JavaScript. */
    char *result = ratls_inspect_with(host_c, (unsigned short)port, ca_c,
                                      "{\"key_exchange\":\"require_hybrid\"}");

    (*env)->ReleaseStringUTFChars(env, host, host_c);
    if (ca_c) (*env)->ReleaseStringUTFChars(env, ca_cert_path, ca_c);

    jstring json = (*env)->NewStringUTF(env, result ? result : "{\"error\":\"FFI returned null\"}");
    if (result) ratls_free_string(result);
    return json;
}

// RA-TLS HTTP POST. Arg order mirrors the FFI (host, port, ca, path, body,
// headers). ca_cert_path and headers_json may be null.
JNIEXPORT jstring JNICALL
Java_org_privasys_nativeratls_NativeRaTlsBridge_nativePost(
    JNIEnv *env, jclass clazz, jstring host, jint port, jstring ca_cert_path,
    jstring path, jstring body, jstring headers_json) {
    const char *host_c = (*env)->GetStringUTFChars(env, host, NULL);
    const char *ca_c = ca_cert_path ? (*env)->GetStringUTFChars(env, ca_cert_path, NULL) : NULL;
    const char *path_c = (*env)->GetStringUTFChars(env, path, NULL);
    const char *body_c = (*env)->GetStringUTFChars(env, body, NULL);
    const char *headers_c = headers_json ? (*env)->GetStringUTFChars(env, headers_json, NULL) : NULL;

    char *result = ratls_post(host_c, (unsigned short)port, ca_c, path_c, body_c, headers_c);

    (*env)->ReleaseStringUTFChars(env, host, host_c);
    if (ca_c) (*env)->ReleaseStringUTFChars(env, ca_cert_path, ca_c);
    (*env)->ReleaseStringUTFChars(env, path, path_c);
    (*env)->ReleaseStringUTFChars(env, body, body_c);
    if (headers_c) (*env)->ReleaseStringUTFChars(env, headers_json, headers_c);

    jstring json = (*env)->NewStringUTF(env, result ? result : "{\"error\":\"FFI returned null\"}");
    if (result) ratls_free_string(result);
    return json;
}

// RA-TLS HTTP request with an explicit method (GET/POST/PUT/DELETE/...). An
// empty body sends no body. Arg order mirrors the FFI (method, host, port, ca,
// path, body, headers). ca_cert_path and headers_json may be null.
JNIEXPORT jstring JNICALL
Java_org_privasys_nativeratls_NativeRaTlsBridge_nativeRequest(
    JNIEnv *env, jclass clazz, jstring method, jstring host, jint port,
    jstring ca_cert_path, jstring path, jstring body, jstring headers_json) {
    const char *method_c = (*env)->GetStringUTFChars(env, method, NULL);
    const char *host_c = (*env)->GetStringUTFChars(env, host, NULL);
    const char *ca_c = ca_cert_path ? (*env)->GetStringUTFChars(env, ca_cert_path, NULL) : NULL;
    const char *path_c = (*env)->GetStringUTFChars(env, path, NULL);
    const char *body_c = (*env)->GetStringUTFChars(env, body, NULL);
    const char *headers_c = headers_json ? (*env)->GetStringUTFChars(env, headers_json, NULL) : NULL;

    char *result = ratls_request(method_c, host_c, (unsigned short)port, ca_c, path_c, body_c, headers_c);

    (*env)->ReleaseStringUTFChars(env, method, method_c);
    (*env)->ReleaseStringUTFChars(env, host, host_c);
    if (ca_c) (*env)->ReleaseStringUTFChars(env, ca_cert_path, ca_c);
    (*env)->ReleaseStringUTFChars(env, path, path_c);
    (*env)->ReleaseStringUTFChars(env, body, body_c);
    if (headers_c) (*env)->ReleaseStringUTFChars(env, headers_json, headers_c);

    jstring json = (*env)->NewStringUTF(env, result ? result : "{\"error\":\"FFI returned null\"}");
    if (result) ratls_free_string(result);
    return json;
}

JNIEXPORT jstring JNICALL
Java_org_privasys_nativeratls_NativeRaTlsBridge_nativeRequestWith(
    JNIEnv *env, jclass clazz, jstring method, jstring host, jint port,
    jstring ca_cert_path, jstring path, jstring body, jstring headers_json,
    jstring options_json) {
    const char *method_c = (*env)->GetStringUTFChars(env, method, NULL);
    const char *host_c = (*env)->GetStringUTFChars(env, host, NULL);
    const char *ca_c = ca_cert_path ? (*env)->GetStringUTFChars(env, ca_cert_path, NULL) : NULL;
    const char *path_c = (*env)->GetStringUTFChars(env, path, NULL);
    const char *body_c = (*env)->GetStringUTFChars(env, body, NULL);
    const char *headers_c = headers_json ? (*env)->GetStringUTFChars(env, headers_json, NULL) : NULL;
    const char *options_c = options_json ? (*env)->GetStringUTFChars(env, options_json, NULL) : NULL;

    char *result = ratls_request_with(method_c, host_c, (unsigned short)port, ca_c, path_c, body_c, headers_c, options_c);

    (*env)->ReleaseStringUTFChars(env, method, method_c);
    (*env)->ReleaseStringUTFChars(env, host, host_c);
    if (ca_c) (*env)->ReleaseStringUTFChars(env, ca_cert_path, ca_c);
    (*env)->ReleaseStringUTFChars(env, path, path_c);
    (*env)->ReleaseStringUTFChars(env, body, body_c);
    if (headers_c) (*env)->ReleaseStringUTFChars(env, headers_json, headers_c);
    if (options_c) (*env)->ReleaseStringUTFChars(env, options_json, options_c);

    jstring json = (*env)->NewStringUTF(env, result ? result : "{\"error\":\"FFI returned null\"}");
    if (result) ratls_free_string(result);
    return json;
}

JNIEXPORT jstring JNICALL
Java_org_privasys_nativeratls_NativeRaTlsBridge_nativeVerify(
    JNIEnv *env, jclass clazz, jstring host, jint port, jstring ca_cert_path,
    jstring policy_json) {
    const char *host_c = (*env)->GetStringUTFChars(env, host, NULL);
    const char *ca_c = ca_cert_path ? (*env)->GetStringUTFChars(env, ca_cert_path, NULL) : NULL;
    const char *policy_c = (*env)->GetStringUTFChars(env, policy_json, NULL);

    char *result = ratls_verify(host_c, (unsigned short)port, ca_c, policy_c);

    (*env)->ReleaseStringUTFChars(env, host, host_c);
    if (ca_c) (*env)->ReleaseStringUTFChars(env, ca_cert_path, ca_c);
    (*env)->ReleaseStringUTFChars(env, policy_json, policy_c);

    jstring json = (*env)->NewStringUTF(env, result ? result : "{\"error\":\"FFI returned null\"}");
    if (result) ratls_free_string(result);
    return json;
}

/* ratls_request_bytes: returns Object[]{Integer status, byte[] body, String error}.
 * On success error is null; on failure status is 0, body is null and error is the
 * {"error": ...} JSON the string calls return. */
JNIEXPORT jobjectArray JNICALL
Java_org_privasys_nativeratls_NativeRaTlsBridge_nativeRequestBytes(
    JNIEnv *env, jclass clazz, jstring method, jstring host, jint port,
    jstring ca_cert_path, jstring path, jstring body, jstring headers_json,
    jstring options_json) {
    const char *method_c = (*env)->GetStringUTFChars(env, method, NULL);
    const char *host_c = (*env)->GetStringUTFChars(env, host, NULL);
    const char *ca_c = ca_cert_path ? (*env)->GetStringUTFChars(env, ca_cert_path, NULL) : NULL;
    const char *path_c = (*env)->GetStringUTFChars(env, path, NULL);
    const char *body_c = (*env)->GetStringUTFChars(env, body, NULL);
    const char *headers_c = headers_json ? (*env)->GetStringUTFChars(env, headers_json, NULL) : NULL;
    const char *options_c = options_json ? (*env)->GetStringUTFChars(env, options_json, NULL) : NULL;

    RatlsResponse *resp = ratls_request_bytes(method_c, host_c, (unsigned short)port, ca_c, path_c, body_c, headers_c, options_c);

    (*env)->ReleaseStringUTFChars(env, method, method_c);
    (*env)->ReleaseStringUTFChars(env, host, host_c);
    if (ca_c) (*env)->ReleaseStringUTFChars(env, ca_cert_path, ca_c);
    (*env)->ReleaseStringUTFChars(env, path, path_c);
    (*env)->ReleaseStringUTFChars(env, body, body_c);
    if (headers_c) (*env)->ReleaseStringUTFChars(env, headers_json, headers_c);
    if (options_c) (*env)->ReleaseStringUTFChars(env, options_json, options_c);

    jclass objectClass = (*env)->FindClass(env, "java/lang/Object");
    jobjectArray out = (*env)->NewObjectArray(env, 3, objectClass, NULL);
    if (!resp) {
        (*env)->SetObjectArrayElement(env, out, 2, (*env)->NewStringUTF(env, "{\"error\":\"FFI returned null\"}"));
        return out;
    }
    jclass integerClass = (*env)->FindClass(env, "java/lang/Integer");
    jmethodID valueOf = (*env)->GetStaticMethodID(env, integerClass, "valueOf", "(I)Ljava/lang/Integer;");
    (*env)->SetObjectArrayElement(env, out, 0, (*env)->CallStaticObjectMethod(env, integerClass, valueOf, (jint)resp->status));
    if (resp->error) {
        (*env)->SetObjectArrayElement(env, out, 2, (*env)->NewStringUTF(env, resp->error));
    } else {
        jbyteArray bytes = (*env)->NewByteArray(env, (jsize)resp->body_len);
        if (resp->body_len > 0) {
            (*env)->SetByteArrayRegion(env, bytes, 0, (jsize)resp->body_len, (const jbyte *)resp->body);
        }
        (*env)->SetObjectArrayElement(env, out, 1, bytes);
    }
    ratls_free_response(resp);
    return out;
}
