// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

import { Platform } from 'react-native';
import { requireNativeModule } from 'expo-modules-core';
import type { AttestationResult, AttestationError, KeyExchange, QuoteVerdict, VerificationPolicy, PostResult, VerifyErrorKind } from './NativeRaTls.types.js';

const NativeRaTls = Platform.OS !== 'web' ? requireNativeModule('NativeRaTls') : null;

/**
 * One cryptographic operation, synchronously (ra-tls-clients
 * v0.18.0). Byte strings travel as lowercase hex. Throws on a refusal; use the
 * wallet's crypto module (src/services/crypto.ts), not this.
 */
export function cryptoCall(request: Record<string, unknown>): Record<string, unknown> {
    if (!NativeRaTls) throw new Error('NativeRaTls is not available on web');
    const out = JSON.parse(NativeRaTls.crypto(JSON.stringify(request))) as {
        ok?: Record<string, unknown>;
        error?: string;
    };
    if (out.error !== undefined || !out.ok) throw new Error(`crypto ${String(request.op)}: ${out.error ?? 'no answer'}`);
    return out.ok;
}

/** A new X-Wing key kept on this device for `ttlSeconds` (at most a day).
 *  Only its handle, public key and expiry come back; the private key stays in
 *  the library and the platform's key store. */
export function cryptoNewPersistedKey(ttlSeconds: number): { handle: string; pk: string; expires_at: number } {
    if (!NativeRaTls) throw new Error('NativeRaTls is not available on web');
    const out = JSON.parse(NativeRaTls.cryptoNewPersistedKey(ttlSeconds)) as {
        ok?: { handle: string; pk: string; expires_at: number };
        error?: string;
    };
    if (out.error !== undefined || !out.ok) throw new Error(`crypto persisted key: ${out.error ?? 'no answer'}`);
    return out.ok;
}

/** A new static X-Wing key for one use ("notify": the wallet's push keys),
 *  kept on this device until forgotten. It opens only that use's messages.
 *  Only its handle and public key come back. */
export function cryptoNewStaticKey(use: 'notify'): { handle: string; pk: string; use: string } {
    if (!NativeRaTls) throw new Error('NativeRaTls is not available on web');
    const out = JSON.parse(NativeRaTls.cryptoNewStaticKey(use)) as {
        ok?: { handle: string; pk: string; use: string };
        error?: string;
    };
    if (out.error !== undefined || !out.ok) throw new Error(`crypto static key: ${out.error ?? 'no answer'}`);
    return out.ok;
}

/** At start-up: the kept X-Wing keys back into the library (unexpired ones,
 *  and static ones). Returns how many were restored. */
export function cryptoRestore(): number {
    if (!NativeRaTls) throw new Error('NativeRaTls is not available on web');
    return NativeRaTls.cryptoRestore() as number;
}

/**
 * Load the credential store's key into the library (verifier credentials):
 * "ready" (put back), "new" (none was kept: a new one), or "reset" (the kept
 * one is permanently gone: a new one, and the store's files must be dropped).
 * Throws with kind "key_unavailable" when the phone cannot give it now
 * (locked): nothing was touched, try later. The key itself never reaches
 * JavaScript; the store seals and opens by its alias through crypto().
 */
export function credentialStoreOpen(): 'ready' | 'new' | 'reset' {
    if (!NativeRaTls) throw new Error('NativeRaTls is not available on web');
    const out = JSON.parse(NativeRaTls.credentialStoreOpen()) as { ok?: { state?: string }; error?: string; kind?: string };
    const state = out.ok?.state;
    if (state === 'ready' || state === 'new' || state === 'reset') return state;
    throw new StoreCryptoError(out.kind === 'key_unavailable' ? 'key_unavailable' : 'failed', out.error ?? 'the credential store key did not open');
}

/** Delete the credential store's key everywhere (wiping the wallet). */
export function credentialStoreDelete(): void {
    if (!NativeRaTls) throw new Error('NativeRaTls is not available on web');
    const out = JSON.parse(NativeRaTls.credentialStoreDelete()) as { ok?: unknown; error?: string };
    if (!out.ok) throw new Error(out.error ?? 'the credential store key was not deleted');
}

/** The library alias the credential store seals and opens with. */
export const CREDENTIAL_STORE_ALIAS = 'privasys.credential-store';

/**
 * Why the credential store's crypto refused: the key is not loaded now
 * (`key_unavailable`: touch nothing, try later), a sealed file does not open
 * under it (`auth_failed`: that file is not the store's), or anything else.
 */
export class StoreCryptoError extends Error {
    constructor(
        readonly kind: 'key_unavailable' | 'auth_failed' | 'failed',
        message: string,
    ) {
        super(message);
        this.name = 'StoreCryptoError';
    }
}

function aead(request: Record<string, unknown>): Record<string, unknown> {
    if (!NativeRaTls) throw new Error('NativeRaTls is not available on web');
    const out = JSON.parse(NativeRaTls.crypto(JSON.stringify(request))) as { ok?: Record<string, unknown>; error?: string; kind?: string };
    if (out.ok && out.error === undefined) return out.ok;
    const kind = out.kind === 'key_unavailable' || out.kind === 'auth_failed' ? out.kind : 'failed';
    throw new StoreCryptoError(kind, `crypto ${String(request.op)}: ${out.error ?? 'no answer'}`);
}

/** Seal bytes (hex) with the credential store's key, bound to `aad` (hex): nonce || ciphertext || tag, hex. */
export function credentialSeal(aadHex: string, ptHex: string): string {
    return String(aead({ op: 'aes256gcm_seal', alias: CREDENTIAL_STORE_ALIAS, aad: aadHex, pt: ptHex }).sealed ?? '');
}

/** Open what credentialSeal sealed under the same `aad`: the bytes, hex. */
export function credentialOpen(sealedHex: string, aadHex: string): string {
    return String(aead({ op: 'aes256gcm_open', alias: CREDENTIAL_STORE_ALIAS, sealed: sealedHex, aad: aadHex }).pt ?? '');
}

/** An Error carrying the native RA-TLS failure category, so callers can branch
 *  their recovery UX (continue-anyway vs show-the-problem). */
/** Connection options of `request()` (RA-TLS v2 trust selection). */
export interface RequestOptions {
    attestation?: 'challenge' | 'deterministic' | 'none';
    trust?: 'auto' | 'fleet' | 'public';
    /** Set by this module, never by a caller (keyExchangeFor). */
    key_exchange?: KeyExchange;
    /** The only app this request may go to: the workload app id (OID 4.1) the
     *  certificate of this very connection must carry. Otherwise nothing is
     *  sent and it fails as `app_mismatch`. Library v0.16.3 and later. */
    app_id?: string;
}

/**
 * Hosts reached with public trust that may still fall back to a classical
 * key exchange, matched on the exact host, never a suffix. Empty: the only
 * host the wallet reaches with public trust is privasys.id (services/fido2,
 * the identity provider), a Privasys host that offers the hybrid group and
 * accepts it alone, as do as.privasys.org and the control-plane API hosts
 * (the CLI requires it of the same hosts: cli internal/pqtls).
 */
const CLASSICAL_ALLOWED: readonly string[] = [];

/**
 * Every connection requires the hybrid post-quantum key exchange: all of
 * Privasys's enclaves and hosts offer it, and the library always has it, so
 * a connection without it is refused (`classical_key_exchange`) and never
 * retried without it. Only a host in CLASSICAL_ALLOWED, reached with public
 * trust, is left to prefer it. Applied here, below every caller, so no caller
 * can leave it out or ask for less.
 */
function keyExchangeFor(host: string, options?: RequestOptions): RequestOptions {
    const bare = host.trim().toLowerCase().replace(/\.$/, '');
    if (options?.trust === 'public' && CLASSICAL_ALLOWED.includes(bare)) return { ...options, key_exchange: 'prefer' };
    return { ...options, key_exchange: 'require_hybrid' };
}

export class RaTlsError extends Error {
    kind?: VerifyErrorKind;
    /** The evidence family the enclave presented, when known (unverified). */
    evidenceFamily?: string;
    constructor(result: AttestationError) {
        super(result.error);
        this.name = 'RaTlsError';
        this.kind = result.kind;
        this.evidenceFamily = result.evidence_family;
    }
}

/**
 * Connect to an enclave and inspect its RA-TLS attestation certificate.
 *
 * This does NOT verify the attestation — it only reads the certificate
 * extensions and returns them for display purposes.
 *
 * @param host  Enclave hostname or IP address.
 * @param port  Enclave port number.
 * @param caCertPath  Optional path to a CA PEM file on disk.
 * @returns Parsed attestation data from the certificate.
 */
export async function inspect(
    host: string,
    port: number,
    caCertPath?: string
): Promise<AttestationResult> {
    if (!NativeRaTls) throw new Error('NativeRaTls is not available on web');
    console.log(`[RA-TLS] inspect → ${host}:${port}`);
    let json: string;
    try {
        json = await NativeRaTls.inspect(host, port, caCertPath ?? null);
    } catch (e: any) {
        console.error(`[RA-TLS] inspect NATIVE THREW: ${e.message}`, e);
        throw e;
    }
    console.log(`[RA-TLS] inspect raw response (${json.length} chars): ${json.substring(0, 300)}`);
    const result: AttestationResult | AttestationError = JSON.parse(json);
    if ('error' in result) {
        console.error(`[RA-TLS] inspect error from native: ${result.error}`);
        throw new RaTlsError(result);
    }
    // Log whichever measurement is appropriate for the TEE family. TDX
    // exposes MRTD; SGX exposes MRENCLAVE. inspect() does parse the
    // attestation OIDs out of the cert (mrtd, mrenclave, workload_*,
    // platform fields), but does NOT verify the quote signature \u2014 that
    // requires a verify() call to the attestation server.
    const measurement =
        result.mrtd ?? result.mrenclave ?? null;
    console.log(
        `[RA-TLS] inspect OK — tee=${result.tee_type ?? 'unknown'} ` +
        `measurement=${measurement ? measurement.substring(0, 16) + '…' : 'none'}`
    );
    return result;
}

/**
 * Connect to an enclave and verify its RA-TLS certificate against a policy.
 *
 * The evidence is obtained after the TLS handshake (RA-TLS v2). In challenge
 * mode the enclave binds it to this connection's TLS exporter value, proving
 * liveness.
 *
 * @param host    Enclave hostname or IP address.
 * @param port    Enclave port number.
 * @param policy  Verification policy specifying expected measurements.
 * @param caCertPath  Optional path to a CA PEM file on disk.
 * @returns Verified attestation data.
 * @throws If the certificate fails policy verification.
 */
export async function verify(
    host: string,
    port: number,
    policy: VerificationPolicy,
    caCertPath?: string
): Promise<AttestationResult> {
    if (!NativeRaTls) throw new Error('NativeRaTls is not available on web');
    const policyJson = JSON.stringify({ ...policy, key_exchange: 'require_hybrid' } satisfies VerificationPolicy);
    const json: string = await NativeRaTls.verify(host, port, caCertPath ?? null, policyJson);
    const result: AttestationResult | AttestationError = JSON.parse(json);
    if ('error' in result) throw new RaTlsError(result);
    return result;
}

/**
 * Verify an SGX quote that came without a connection (a vault's identity,
 * relayed by privasys.id) with the attestation servers, as verify() does:
 * Privasys's server with this phone's token, every server confirming. Throws
 * a RaTlsError on any refusal. The answer's report_data is the caller's to
 * check: the servers judge only the quote's signature chain and TCB.
 *
 * @param quote  The quote, base64url.
 * @param mrenclave  When given, the quote is refused unless it carries it.
 */
export async function verifyQuote(
    quote: string,
    attestationServerToken: string,
    mrenclave?: string,
): Promise<QuoteVerdict> {
    if (!NativeRaTls) throw new Error('NativeRaTls is not available on web');
    const request = {
        tee: 'sgx',
        quote,
        attestation_server_token: attestationServerToken,
        ...(mrenclave ? { mrenclave } : {}),
    };
    const json: string = await NativeRaTls.verifyQuote(JSON.stringify(request));
    const result = JSON.parse(json) as QuoteVerdict | AttestationError;
    if ('error' in result) throw new RaTlsError(result);
    if (result.valid !== true || typeof result.mrenclave !== 'string' || typeof result.report_data !== 'string') {
        throw new RaTlsError({ error: 'the quote verification returned no verdict', kind: 'quote_invalid' });
    }
    return { ...result, mrenclave: result.mrenclave.toLowerCase(), report_data: result.report_data.toLowerCase() };
}

/**
 * Connect to an enclave via RA-TLS and make an HTTP POST request.
 *
 * The connection uses the same RA-TLS handshake as inspect/verify,
 * so it accepts the enclave's self-signed attestation certificate.
 *
 * @param host  Enclave hostname or IP address.
 * @param port  Enclave port number.
 * @param path  HTTP path (e.g. "/fido2/register/begin").
 * @param body  JSON request body string.
 * @param headers  Optional extra request headers (e.g. the disclosure voucher).
 * @param caCertPath  Optional path to a CA PEM file on disk.
 * @returns Parsed response with status code and body.
 */
export async function post(
    host: string,
    port: number,
    path: string,
    body: string,
    headers?: Record<string, string>,
    caCertPath?: string
): Promise<PostResult> {
    if (!NativeRaTls) throw new Error('NativeRaTls is not available on web');
    console.log(`[RA-TLS] post → ${host}:${port}${path} (${body.length} bytes)`);
    const headersJson =
        headers && Object.keys(headers).length > 0 ? JSON.stringify(headers) : null;
    let json: string;
    try {
        // ratls_post is ratls_request_with("POST") with no options: the same
        // call, with the key exchange this module requires.
        json = await NativeRaTls.requestWith(
            'POST', host, port, path, body, headersJson, caCertPath ?? null, JSON.stringify(keyExchangeFor(host))
        );
    } catch (e: any) {
        console.error(`[RA-TLS] post NATIVE THREW: ${e.message}`, e);
        throw e;
    }
    const result: PostResult | AttestationError = JSON.parse(json);
    if ('error' in result) {
        console.error(`[RA-TLS] post error from native: ${result.error}${result.kind ? ` (${result.kind})` : ''}`);
        throw new RaTlsError(result);
    }
    // Never the body: an enclave answers with disclosure tokens and identity
    // details, and the log is kept on disk and sent to support.
    console.log(`[RA-TLS] post OK — status=${result.status} (${result.body.length} chars)`);
    return result;
}

/**
 * Connect to an enclave via RA-TLS and make an HTTP request with an
 * arbitrary method (GET, POST, PUT, DELETE, ...).
 *
 * Same RA-TLS handshake as post(); an empty body sends no body (correct
 * for GET/DELETE).
 *
 * @param method  HTTP method (e.g. "GET").
 * @param host    Enclave hostname or IP address.
 * @param port    Enclave port number.
 * @param path    HTTP path (e.g. "/tools/list_root").
 * @param body    Request body string ("" for none).
 * @param headers Optional extra request headers.
 * @param caCertPath  Optional path to a CA PEM file on disk.
 * @param options  Connection options. `attestation` selects the evidence
 *   exchange (challenge by default); `trust` selects the anchors the chain
 *   must reach (auto by default). A host that is not an enclave, such as the
 *   identity provider, is reached with `{ attestation: 'none', trust: 'public' }`:
 *   an ordinary TLS connection verified against the public PKI. The key
 *   exchange is this module's, never the caller's (keyExchangeFor).
 * @returns Parsed response with status code and body.
 */
export async function request(
    method: string,
    host: string,
    port: number,
    path: string,
    body: string,
    headers?: Record<string, string>,
    caCertPath?: string,
    options?: RequestOptions
): Promise<PostResult> {
    if (!NativeRaTls) throw new Error('NativeRaTls is not available on web');
    const headersJson =
        headers && Object.keys(headers).length > 0 ? JSON.stringify(headers) : null;
    const json: string = await NativeRaTls.requestWith(
        method, host, port, path, body, headersJson, caCertPath ?? null, JSON.stringify(keyExchangeFor(host, options))
    );
    const result: PostResult | AttestationError = JSON.parse(json);
    if ('error' in result) throw new RaTlsError(result);
    return result;
}

/**
 * An RA-TLS request whose response body comes back as raw bytes, for a binary
 * body (a PDF, an image): the string calls hand the body over inside a JSON
 * string, which cannot carry arbitrary bytes. Same connection and checks as
 * `request()`. Library v0.15.0 and later.
 */
export async function requestBytes(
    method: string,
    host: string,
    port: number,
    path: string,
    body: string,
    headers?: Record<string, string>,
    caCertPath?: string,
    options?: RequestOptions
): Promise<{ status: number; body: Uint8Array }> {
    if (!NativeRaTls) throw new Error('NativeRaTls is not available on web');
    const headersJson =
        headers && Object.keys(headers).length > 0 ? JSON.stringify(headers) : null;
    const r: { status?: number; body?: Uint8Array; error?: string } = await NativeRaTls.requestBytes(
        method, host, port, path, body, headersJson, caCertPath ?? null, JSON.stringify(keyExchangeFor(host, options))
    );
    if (r.error) {
        let parsed: AttestationError;
        try {
            parsed = JSON.parse(r.error);
        } catch {
            parsed = { error: r.error } as AttestationError;
        }
        throw new RaTlsError(parsed);
    }
    return { status: r.status ?? 0, body: r.body ?? new Uint8Array(0) };
}

/**
 * A `fetch`-shaped adapter over the RA-TLS transport, suitable for
 * passing to an SDK that accepts a custom `fetch` (e.g.
 * `@privasys/drive-sdk`'s `PrivasysDrive.connect({ fetch })`).
 *
 * It routes requests whose host matches `enclaveHost` over RA-TLS (via
 * `request()`), and everything else over the platform `fetch` (so a
 * single injected fetch can serve both the enclave `baseUrl` and a
 * plain-TLS control-plane host like the management service).
 *
 * Only string/undefined bodies are supported over the RA-TLS leg
 * (JSON APIs); binary/streaming bodies fall back to an error, matching
 * the JSON-only transport. Response bodies are returned as text.
 */
export function makeRaTlsFetch(opts: {
    enclaveHost: string;
    port?: number;
    caCertPath?: string;
    platformFetch?: typeof fetch;
    /** Send nothing unless the enclave is this app (RequestOptions.app_id). */
    appId?: string;
}): typeof fetch {
    const platformFetch = opts.platformFetch ?? fetch;
    const port = opts.port ?? 443;
    const adapter = async (input: any, init?: any): Promise<Response> => {
        const url = new URL(typeof input === 'string' ? input : input.url);
        if (url.hostname !== opts.enclaveHost) {
            return platformFetch(input as any, init);
        }
        const method = (init?.method ?? 'GET').toUpperCase();
        let body = '';
        if (init?.body != null) {
            if (typeof init.body !== 'string') {
                throw new Error('RA-TLS fetch adapter supports string bodies only');
            }
            body = init.body;
        }
        const headers: Record<string, string> = {};
        if (init?.headers) {
            const h = init.headers as any;
            if (typeof h.forEach === 'function') {
                h.forEach((v: string, k: string) => { headers[k] = v; });
            } else {
                for (const k of Object.keys(h)) headers[k] = h[k];
            }
        }
        const res = await request(
            method, opts.enclaveHost, port,
            url.pathname + url.search, body, headers, opts.caCertPath,
            opts.appId ? { app_id: opts.appId } : undefined
        );
        return new Response(res.body, {
            status: res.status,
            headers: { 'Content-Type': 'application/json' },
        });
    };
    return adapter as unknown as typeof fetch;
}

export type { AttestationResult, AttestationError, GpuVerdict, KeyExchange, QuoteVerdict, VerificationPolicy, PostResult, VerifyErrorKind } from './NativeRaTls.types.js';

