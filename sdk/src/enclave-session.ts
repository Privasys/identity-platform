// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

/**
 * PrivasysSession — browser-side session-relay client.
 *
 * Lets a browser SDK reach an enclave app through a TLS-terminating gateway
 * while keeping the request/response body confidential to the enclave.
 *
 * Flow:
 *   1. Generate ephemeral P-256 keypair via WebCrypto.
 *   2. Pass `sdk_pub` (SEC1 uncompressed, base64url) to the wallet, which
 *      attests the enclave end-to-end and brings back `{enc_pub, session_id,
 *      app_envelope}` plus a wallet signature binding the session to a
 *      proven enclave identity.
 *   3. Derive K = HKDF-SHA256(salt = session_id, info = "privasys-session/v1",
 *      L = 32, IKM = ECDH(sdk_priv, enc_pub)).
 *   4. For every subsequent fetch, encrypt the request body with AES-256-GCM
 *      under K; the enclave decrypts and re-encrypts the response.
 *
 * Only the SDK and the enclave hold K. The gateway (which terminates the
 * outer LE-TLS handshake) never sees plaintext.
 *
 * Wire format (request and response bodies):
 *   Content-Type:  application/privasys-sealed+cbor
 *   Authorization: PrivasysSession <session_id>
 *   Body:          CBOR{v: 1, ctr: u64, ct: bytes}
 *   AD:            method || ":" || path || ":" || session_id   (UTF-8)
 *
 * Nonces are derived deterministically per direction:
 *   nonce[0..4)   = direction prefix (4B)
 *   nonce[4..12)  = ctr_be (big-endian u64)
 *
 * The direction prefix is HKDF("dir-prefix", info = "c2s" or "s2c"), so the
 * same K can safely be used in both directions.
 */

import { RequestRefusedError, UnsealedAnswerError } from './client/types';
import {
    base64UrlDecode, base64UrlEncode, bytesEqual, concat, decodeSealed, encodeSealed,
    readByteString, readTextString, readUint,
} from './sealed-encoding';
import * as wire from './sealed-wire';

const SEALED_CONTENT_TYPE = 'application/privasys-sealed+cbor';
// Envelope-in-header transport for bodyless methods (GET/HEAD): fetch
// refuses a body on those, so the sealed envelope rides base64url in
// this header. Mirrored by the enclave relay (sessionrelay.go).
const SEALED_ENVELOPE_HEADER = 'X-Privasys-Sealed';
const SEALED_STREAM_CONTENT_TYPE = 'application/privasys-sealed-stream+cbor';
const SESSION_AUTH_SCHEME = 'PrivasysSession';
const HKDF_INFO = new TextEncoder().encode('privasys-session/v1');
const DIR_C2S = new TextEncoder().encode('privasys-dir/c2s');
const DIR_S2C = new TextEncoder().encode('privasys-dir/s2c');
// WebSocket streams use SEPARATE, PER-STREAM direction prefixes: the HKDF
// info folds the stream's hex id into these labels
// (`privasys-dir/ws-c2s/<streamHex>`). The AES-GCM nonce is
// `prefix[0..4) || ctr`, and reusing a (key, nonce) pair is catastrophic —
// it leaks the keystream — so every stream having its own keystream is what
// lets one session hold many concurrent WebSockets (and reopen freely)
// without ever colliding with each other or with the HTTP request/response
// nonces. Mirrored by the enclave relay (sessionrelay.go / mux.go).
const DIR_WS_C2S_LABEL = 'privasys-dir/ws-c2s';
const DIR_WS_S2C_LABEL = 'privasys-dir/ws-s2c';
/** Reserved WS subprotocol marking a sealed session-relay WebSocket. A
 *  browser `WebSocket` cannot set an Authorization header, so the SDK
 *  advertises `[marker, sessionId, streamHex]` in Sec-WebSocket-Protocol.
 *  The GATEWAY terminates the socket, echoes the marker, and relays the
 *  sealed frames as one multiplexed stream over its pooled enclave leg;
 *  the enclave demuxes, unseals and forwards to the app's own WebSocket.
 *  Mirrored by the gateway (wsmux) and the enclave relay (mux.go). */
const SEALED_WS_SUBPROTOCOL = 'privasys.sealed.v1';
const INIT_PATH = '/__privasys/session-bootstrap';

/**
 * Stable reason the enclave gives for refusing an EncAuth voucher
 * (crypto-contract §8.4). `workload-changed` = the app's code or
 * configuration changed since the user verified it; `enc-changed` = the
 * hosting platform's identity/measurement changed; both require a fresh
 * wallet ceremony in which the wallet shows the user exactly what
 * changed. `voucher-expired` / `voucher-invalid` are voucher-lifecycle
 * refusals — nothing changed on the enclave side.
 */
export type EncAuthRejectReason =
    | 'enc-changed'
    | 'workload-changed'
    | 'voucher-expired'
    | 'voucher-invalid';

const ENCAUTH_REJECT_REASONS: readonly EncAuthRejectReason[] = [
    'enc-changed',
    'workload-changed',
    'voucher-expired',
    'voucher-invalid',
];

/** Narrow an enclave-supplied reject-reason string to the known union. */
function parseRejectReason(v: string | undefined): EncAuthRejectReason | undefined {
    return ENCAUTH_REJECT_REASONS.includes(v as EncAuthRejectReason)
        ? (v as EncAuthRejectReason)
        : undefined;
}

/**
 * The wallet-signed silent-rebind voucher, as the identity provider hands it
 * out for one use. The SDK forwards it verbatim to the enclave's
 * `/__privasys/session-bootstrap` endpoint; verification happens entirely
 * inside the enclave.
 */
export interface EncAuthEnvelope {
    v: 1;
    payload: string;  // base64url(canonical CBOR)
    hw_sig: string;   // base64url(64 B R||S)
    idp_sig: string;  // base64url(64 B R||S)
    /** The identity provider's statement that this voucher is used with the
     *  SDK key of this bootstrap (a JWT). */
    bind?: string;
}

/**
 * Gets the voucher for one bootstrap, made with the SDK key `sdkPub` (SEC1
 * uncompressed P-256). Null when there is none; it throws when that cannot be
 * told now.
 */
export type GetEncAuth = (sdkPub: Uint8Array) => Promise<EncAuthEnvelope | null | undefined>;

/**
 * Liveness of a sealed session, as the SDK sees it:
 *
 *  - `ok`: requests flow.
 *  - `recovering`: the enclave forgot the session (idle TTL, restart) and
 *    the SDK is re-bootstrapping it from the stored voucher with no user
 *    involvement. `reason` names a transient obstacle (`unavailable`,
 *    `rate-limited`) when there is one. Requests in flight may fail; the
 *    next one retries.
 *  - `reapproval-required`: the enclave refused the voucher, so recovery
 *    needs the holder (one tap in the wallet). `reason` says why:
 *    `workload-changed` (the app was updated), `enc-changed` (the hosting
 *    platform changed), `voucher-expired`, `voucher-invalid`, or
 *    `no-voucher`. `AuthFrame.app()` asks the wallet for a new approval.
 *  - `signed-out`: the Privasys ID session itself ended (the refresh-token
 *    chain is dead), so nothing can be resumed silently; `connect()` runs a
 *    sign-in.
 *  - `headers-not-sealed`: the page requires sealed headers for this host,
 *    and the host's new answer does not offer them. Nothing more is sent.
 */
export type SealedSessionStatus = 'ok' | 'recovering' | 'reapproval-required' | 'signed-out' | 'headers-not-sealed';

export interface SealedSessionState {
    status: SealedSessionStatus;
    reason?: string;
}

/** Waits applied when the enclave rate-limits voucher-backed rebinds: its
 *  budget is a fixed one-minute window, so one bounded wait usually lands
 *  in the next window instead of failing a request the user is waiting on. */
const REBIND_RATE_LIMIT_WAITS_MS = [15_000, 45_000];

/** Waits applied while the app cannot answer a bootstrap: a host that has just
 *  restarted loads its apps one after another, which takes a minute or two.
 *  Past the last wait the session stays `recovering` and the next request
 *  tries again. */
const REBIND_UNAVAILABLE_WAITS_MS = [5_000, 10_000, 15_000, 30_000, 30_000];

/** True for a bootstrap answer that says nothing about the voucher: the app is
 *  not loaded yet (404), or the host or the gateway in front of it is not
 *  ready. The enclave has not judged the voucher, so the holder has nothing to
 *  approve yet; an enclave that did change refuses the voucher once it answers. */
function isBootstrapUnavailable(status: number): boolean {
    return status === 404 || status === 408 || status === 425 || status >= 500;
}

interface DerivedKeys {
    aead: CryptoKey;
    c2sPrefix: Uint8Array;
    s2cPrefix: Uint8Array;
    /** HKDF inputs retained so WebSocket streams can derive PER-STREAM
     *  nonce prefixes on demand (see DIR_WS_*): a session runs many
     *  concurrent streams and each needs its own keystream. */
    hkdfIkm: CryptoKey;
    sessionSalt: Uint8Array;
    /** The keys of wire version 2, when the enclave offers it: the session
     *  then speaks that version only. */
    v2?: wire.WireKeys;
}

/** One sending of a request: where it went, and the one it replaces. */
interface Attempt {
    sent?: { sessionId: string; ctr: bigint; at: Clocks };
    replaces?: Attempt['sent'];
}

/** A request is sent again only this soon after it was first sent: the
 *  enclave's record of the first copy outlives it. */
const RESEND_WITHIN_MS = 5 * 60_000;

/** How long a request that has no answer yet holds back the ones after it
 *  (see PrivasysSession.inOrder). */
const ORDER_STALL_MS = 30_000;

interface Clocks { monotonic: number; wall: number }

const now = (): Clocks => ({ monotonic: performance.now(), wall: Date.now() });

/** The longer of the two: the wall clock can be set back, and the monotonic
 *  one stands still while some machines sleep. */
const elapsedSince = (t: Clocks): number => Math.max(performance.now() - t.monotonic, Date.now() - t.wall);

/** Hosts that have offered version 2, as long as this page lives. Version 1
 *  is then refused for them: the gateway can invent the 401 that leads to a
 *  new bootstrap, and take version 2 out of its answer. */
const v2Hosts = new Set<string>();

const downgradeMessage = (host: string): string =>
    `${host} no longer offers sealed sessions version 2: reload the page to connect to it again`;

/** Thrown when the page requires sealed headers for a host that does not
 *  offer them: nothing of the request was sent on such a session. */
export class HeadersNotSealedError extends Error {
    constructor(readonly host: string) {
        super(`${host} did not offer sealed request headers, which this page requires`);
        this.name = 'HeadersNotSealedError';
    }
}

/** Whether the page requires sealed request headers (wire version 2) for a
 *  host now. Read at each bootstrap answer: a page can require it while one
 *  is in flight. */
export type RequireSealedHeaders = () => boolean;

export class PrivasysSession {
    readonly host: string;
    sessionId: string;
    private keys: DerivedKeys;
    private readonly fetchImpl: typeof fetch;
    private c2sCtr = 0n;
    private s2cCtr = 0n;
    /** The send before the next one: see inOrder. */
    private sendChain: Promise<void> = Promise.resolve();
    private getEncAuth?: GetEncAuth;
    /** The voucher-backed rebind in flight: it replaces this session's id
     *  and keys, so one runs at a time and every caller shares it. */
    private rebindInFlight: Promise<boolean> | null = null;
    /** Set once the enclave has refused this session's voucher (or there is
     *  none): no later request may try again. Only a fresh wallet ceremony,
     *  which makes a new session, recovers; retrying would spend the
     *  enclave's rebind budget and end in rate-limited bootstraps, leaving
     *  the page with nothing to show. */
    private rebindRefused = false;
    /** Set when the host offered version 2 before and no longer does. */
    private downgraded = false;
    private requireSealedHeaders: RequireSealedHeaders = () => false;
    /** Set when a rebind came back without the sealed headers the page requires. */
    private headersRefused = false;
    private rebindUnavailableWaitsMs = REBIND_UNAVAILABLE_WAITS_MS;
    private lastState: SealedSessionState = { status: 'ok' };
    /** Liveness listener (see {@link SealedSessionState}); the frame host
     *  forwards it to the adopter page. */
    onStateChange?: (state: SealedSessionState) => void;

    private constructor(host: string, sessionId: string, keys: DerivedKeys, fetchImpl: typeof fetch) {
        this.host = host;
        this.sessionId = sessionId;
        this.keys = keys;
        this.fetchImpl = fetchImpl;
    }

    /**
     * Resume (re-create) a sealed session purely from an EncAuth voucher —
     * no wallet ceremony, no push. This is the page-reload / cold-start
     * path: `K` is never persisted, so a new ephemeral keypair is
     * generated and the enclave re-derives a fresh session against its
     * long-lived identity key after verifying the voucher.
     *
     * Returns a discriminated result so callers can distinguish "user
     * never had a voucher" from "the enclave refused it" (measurement or
     * identity changed → a wallet ceremony is required).
     */
    static async resume(opts: {
        host: string;
        getEncAuth: GetEncAuth;
        fetchImpl?: typeof fetch;
        requireSealedHeaders?: RequireSealedHeaders;
    }): Promise<
        | { session: PrivasysSession }
        | { error: 'no-voucher' | 'rejected' | 'unavailable' | 'rate-limited' | 'downgraded' | 'headers-not-sealed'; reason?: EncAuthRejectReason }
    > {
        const fetchImpl = opts.fetchImpl ?? fetch.bind(globalThis);
        const handshake = await bootstrapWithEncAuth(opts.host, opts.getEncAuth, fetchImpl, opts.requireSealedHeaders);
        if (!handshake.ok) return { error: handshake.error, reason: handshake.reason };

        const session = await PrivasysSession.fromHandshake({
            host: opts.host,
            sessionId: handshake.sessionId,
            sdkPrivateKey: handshake.sdkPrivateKey,
            encPub: handshake.encPub,
            v2Voucher: handshake.v2Voucher,
            fetchImpl,
            getEncAuth: opts.getEncAuth,
        });
        if (opts.requireSealedHeaders) session.requireSealedHeaders = opts.requireSealedHeaders;
        return { session };
    }

    /**
     * Construct a session from a completed handshake. Use this when the SDK
     * has performed the ECDH out-of-band (e.g. the iframe generated the SDK
     * keypair, the wallet attested the enclave, and `encPub` + `sessionId`
     * came back over the broker).
     */
    static async fromHandshake(opts: {
        host: string;
        sessionId: string;
        sdkPrivateKey: CryptoKey;
        encPub: string;
        /** The decoded payload of the voucher the enclave accepted, when it
         *  offers wire version 2. */
        v2Voucher?: Uint8Array;
        fetchImpl?: typeof fetch;
        /** Fetches a fresh voucher, so the session can rebind silently when
         *  the enclave forgets it. */
        getEncAuth?: GetEncAuth;
    }): Promise<PrivasysSession> {
        const fetchImpl = opts.fetchImpl ?? fetch.bind(globalThis);

        const encPubRaw = base64UrlDecode(opts.encPub);
        if (encPubRaw.byteLength !== 65 || encPubRaw[0] !== 0x04) {
            throw new Error('PrivasysSession: enclave public key not SEC1 uncompressed');
        }
        const encPubKey = await crypto.subtle.importKey(
            'raw',
            encPubRaw as BufferSource,
            { name: 'ECDH', namedCurve: 'P-256' },
            false,
            [],
        );

        const sharedBits = await crypto.subtle.deriveBits(
            { name: 'ECDH', public: encPubKey },
            opts.sdkPrivateKey,
            256,
        );

        const sessionIdBytes = base64UrlDecode(opts.sessionId);
        const ikm = await crypto.subtle.importKey('raw', sharedBits, 'HKDF', false, ['deriveBits', 'deriveKey']);
        const aeadBits = await crypto.subtle.deriveBits(
            { name: 'HKDF', hash: 'SHA-256', salt: sessionIdBytes as BufferSource, info: HKDF_INFO as BufferSource },
            ikm,
            256,
        );
        const aead = await crypto.subtle.importKey(
            'raw',
            aeadBits,
            { name: 'AES-GCM', length: 256 },
            false,
            ['encrypt', 'decrypt'],
        );
        const c2sPrefix = new Uint8Array(
            await crypto.subtle.deriveBits(
                { name: 'HKDF', hash: 'SHA-256', salt: sessionIdBytes as BufferSource, info: DIR_C2S as BufferSource },
                ikm,
                32,
            ),
        );
        const s2cPrefix = new Uint8Array(
            await crypto.subtle.deriveBits(
                { name: 'HKDF', hash: 'SHA-256', salt: sessionIdBytes as BufferSource, info: DIR_S2C as BufferSource },
                ikm,
                32,
            ),
        );
        const v2 = opts.v2Voucher ? await wire.WireKeys.derive(ikm, sessionIdBytes, opts.v2Voucher) : undefined;
        const session = new PrivasysSession(
            opts.host,
            opts.sessionId,
            { aead, c2sPrefix, s2cPrefix, hkdfIkm: ikm, sessionSalt: sessionIdBytes, v2 },
            fetchImpl,
        );
        if (opts.getEncAuth) session.getEncAuth = opts.getEncAuth;
        return session;
    }

    /** Take over the keys and id of a voucher-backed bootstrap, in place.
     *  Counters restart because the AAD now embeds the new session id. */
    private async adoptHandshake(handshake: { sessionId: string; sdkPrivateKey: CryptoKey; encPub: string; v2Voucher?: Uint8Array }): Promise<void> {
        const reborn = await PrivasysSession.fromHandshake({
            host: this.host,
            sessionId: handshake.sessionId,
            sdkPrivateKey: handshake.sdkPrivateKey,
            encPub: handshake.encPub,
            v2Voucher: handshake.v2Voucher,
            fetchImpl: this.fetchImpl,
        });
        this.sessionId = reborn.sessionId;
        this.keys = reborn.keys;
        this.c2sCtr = 0n;
        this.s2cCtr = 0n;
    }

    /** Whether this session seals the request's headers, method and query too. */
    get sealsHeaders(): boolean {
        return !!this.keys.v2;
    }

    /** The last check before a version 1 request, stream or socket goes out,
     *  which would leave the caller's headers readable. */
    private assertV1Allowed(): void {
        if (this.requireSealedHeaders()) throw new HeadersNotSealedError(this.host);
    }

    /**
     * Sends a sealed request to the enclave. `path` must include a leading
     * slash and any query string. `body` is encoded as JSON if it is not
     * already a Uint8Array / string.
     */
    async request(method: string, path: string, body?: unknown, init?: RequestInit): Promise<SealedResponse> {
        return this.withResend((attempt) => this.requestOnce(method, path, body, init, attempt));
    }

    /**
     * Send, and send again once when the enclave no longer knows the session:
     * it was evicted or expired, or the enclave restarted. Its answer is then
     * an unsealed 401, which is also what the gateway returns. With a voucher
     * fetcher the session is re-established without the wallet, so a back-end
     * redeploy that kept its measurement is invisible; when that fails, the
     * 401 reaches the caller. A gateway that tampers can invent the 401 and
     * deliver both copies, so on version 2 the second one names the first.
     */
    private async withResend<T extends { status: number; sealed: boolean }>(send: (attempt: Attempt) => Promise<T>): Promise<T> {
        const sentOn = this.sessionId;
        const first: Attempt = {};
        const r = await send(first);
        if (r.status !== 401 || r.sealed || !this.getEncAuth) return r;
        if (!(await this.recoveredSince(sentOn))) {
            if (this.headersRefused) throw new HeadersNotSealedError(this.host);
            if (this.downgraded) throw new Error(downgradeMessage(this.host));
            return r;
        }
        return send({ replaces: first.sent });
    }

    /**
     * Runs `send` (take a counter, seal, put the request on the wire, wait
     * for the answer's headers) after the previous send has its answer's
     * headers. The enclave refuses a counter lower than one it has already
     * seen, so two requests sealed in one order and run in the other would
     * cost the first a 401 "replay": concurrent calls are put on the wire in
     * counter order instead, and every app can call request() and stream()
     * as freely as fetch. A send with no answer after ORDER_STALL_MS stops
     * holding the queue: its frame has long left, in order.
     */
    private inOrder<T>(send: () => Promise<T>): Promise<T> {
        const run = this.sendChain.then(send, send);
        this.sendChain = new Promise<void>((resolve) => {
            const t = setTimeout(resolve, ORDER_STALL_MS);
            const done = (): void => { clearTimeout(t); resolve(); };
            run.then(done, done);
        });
        return run;
    }

    /**
     * After an unsealed 401 on a request sent on `sentOn`: true when the
     * request can be retried on a live session. A concurrent request may
     * already have rebound the session while this one was on the wire; its
     * late 401 then says nothing about the CURRENT session, so retrying on
     * it is enough, and starting another bootstrap would only spend the
     * enclave's rebind budget and swap the live keys again. Only a 401 for
     * the session we are still on triggers a (coalesced) rebind.
     */
    private async recoveredSince(sentOn: string): Promise<boolean> {
        if (this.sessionId !== sentOn) return true;
        return this.tryRebind();
    }

    /** Send one request on wire version 2. The outer request is a POST to the
     *  path with the transport headers: all the caller set is sealed. */
    private async sendV2(v2: wire.WireKeys, sessionId: string, method: string, callerPath: string, body: unknown, init: RequestInit | undefined, attempt: Attempt): Promise<{ resp: Response; path: string; ctr: bigint }> {
        const { path, target } = wire.targetOf(this.host, callerPath);
        const plaintext = serializePlaintext(body);
        const headers = wire.requestHeaders(init?.headers, plaintext.byteLength > 0);
        // Checked here and not when the 401 came: the bootstrap in between can
        // be held back for longer than the enclave remembers the first copy.
        const { replaces } = attempt;
        if (replaces && elapsedSince(replaces.at) > RESEND_WITHIN_MS) throw new RequestRefusedError(401, 'resend-too-late');
        const request = wire.encodeRequest(method.toUpperCase(), target, headers, plaintext,
            replaces && { sessionId: base64UrlDecode(replaces.sessionId), ctr: replaces.ctr });
        return this.inOrder(async () => {
            const ctr = this.c2sCtr++;
            attempt.sent = { sessionId, ctr, at: now() };
            const sealed = await wire.seal(v2.c2s, ctr, request, wire.aad.request(path, sessionId));
            const resp = await this.fetchImpl(`https://${this.host}${path}`, {
                method: 'POST',
                headers: { 'Content-Type': SEALED_CONTENT_TYPE, 'Authorization': `${SESSION_AUTH_SCHEME} ${sessionId}` },
                body: sealed as BodyInit,
                redirect: 'error',
                ...(init?.signal ? { signal: init.signal } : {}),
            });
            return { resp, path, ctr };
        });
    }

    private async requestV2(v2: wire.WireKeys, method: string, callerPath: string, body: unknown, init: RequestInit | undefined, attempt: Attempt): Promise<SealedResponse> {
        const r = await this.streamV2(v2, method, callerPath, body, init, attempt);
        const chunks: Uint8Array[] = [];
        const reader = r.body.getReader();
        for (;;) {
            const { value, done } = await reader.read();
            if (done) break;
            chunks.push(value);
        }
        return { status: r.status, sealed: r.sealed, headers: r.headers, body: chunks.length === 1 ? chunks[0] : concat(chunks) };
    }

    private async streamV2(v2: wire.WireKeys, method: string, callerPath: string, body: unknown, init: RequestInit | undefined, attempt: Attempt): Promise<SealedStreamResponse> {
        // One request, one session (see requestOnce): its id is read before
        // anything is awaited, with the keys the caller passed.
        const sessionId = this.sessionId;
        const { resp, path, ctr } = await this.sendV2(v2, sessionId, method, callerPath, body, init, attempt);
        const respCT = resp.headers.get('content-type') ?? '';
        if (!isSealedAnswer(respCT)) {
            discard(resp);
            return { status: recoveryStatus(resp.status), sealed: false, headers: new Headers(), body: streamOf() };
        }
        if (!respCT.startsWith(SEALED_STREAM_CONTENT_TYPE)) {
            const r = await wire.openResponse(v2.s2c, new Uint8Array(await resp.arrayBuffer()), path, sessionId, ctr);
            const refused = r.headers.get(wire.REFUSED_HEADER);
            if (refused !== null) throw new RequestRefusedError(r.status, refused);
            return { status: r.status, sealed: true, headers: r.headers, body: r.body.byteLength ? streamOf(r.body) : streamOf() };
        }
        const reader = resp.body!.getReader();
        try {
            const r = await wire.openStream(v2.s2c, reader, path, sessionId, ctr);
            return { status: r.status, sealed: true, headers: r.headers, body: streamFrom(r.chunks, reader) };
        } catch (e) {
            reader.cancel().catch(() => undefined);
            throw e;
        }
    }

    private async requestOnce(method: string, path: string, body: unknown, init: RequestInit | undefined, attempt: Attempt): Promise<SealedResponse> {
        if (this.keys.v2) return this.requestV2(this.keys.v2, method, path, body, init, attempt);
        const upperMethod = method.toUpperCase();
        // One request, one session. A concurrent request can rebind this
        // session in place (tryRebind swaps the id and keys) while this one
        // is on the wire; its reply is still sealed under the session it was
        // sent on, so decrypting with whatever keys are current by then fails
        // with the browser's opaque OperationError ("the operation failed for
        // an operation-specific reason").
        const sessionId = this.sessionId;
        const keys = this.keys;
        const ad = encodeAD(upperMethod, path, sessionId);

        const plaintext = serializePlaintext(body);
        const resp = await this.inOrder(async () => {
            this.assertV1Allowed();
            const ctr = this.c2sCtr++;
            attempt.sent = { sessionId, ctr, at: now() };
            const nonce = makeNonce(keys.c2sPrefix, ctr);
            const ct = new Uint8Array(
                await crypto.subtle.encrypt(
                    { name: 'AES-GCM', iv: nonce as BufferSource, additionalData: ad as BufferSource },
                    keys.aead,
                    plaintext as BufferSource,
                ),
            );
            const reqBody = encodeSealed({ v: 1, ctr, ct });

            const headers = new Headers(init?.headers);
            headers.set('Content-Type', SEALED_CONTENT_TYPE);
            headers.set('Authorization', `${SESSION_AUTH_SCHEME} ${sessionId}`);

            // fetch forbids a body on GET/HEAD, so for those methods the (tiny —
            // empty-plaintext) envelope travels in the X-Privasys-Sealed header
            // instead. The AAD already binds the real method and path, so the
            // header envelope cannot be replayed onto another route or verb.
            const bodyless = upperMethod === 'GET' || upperMethod === 'HEAD';
            if (bodyless) headers.set(SEALED_ENVELOPE_HEADER, base64UrlEncode(reqBody));

            const url = `https://${this.host}${path}`;
            return this.fetchImpl(url, {
                ...init,
                method: upperMethod,
                headers,
                ...(bodyless ? {} : { body: reqBody as BodyInit }),
            });
        });

        const respCT = resp.headers.get('content-type') ?? '';
        if (!isSealedAnswer(respCT)) {
            discard(resp);
            return { status: recoveryStatus(resp.status), sealed: false, body: new Uint8Array(0), headers: new Headers() };
        }
        // An answer to HEAD has no body (fetch drops it), so nothing to open:
        // only the app's status, which rides X-Privasys-Inner-Status.
        if (upperMethod === 'HEAD') {
            discard(resp);
            return { status: parseInnerStatus(resp.headers, resp.status), sealed: true, body: new Uint8Array(0), headers: resp.headers };
        }
        const respBody = new Uint8Array(await resp.arrayBuffer());
        if (respCT.startsWith(SEALED_STREAM_CONTENT_TYPE)) {
            // Drain the stream into a single Uint8Array so request() retains
            // its single-shot semantics. For SSE callers, use stream() below.
            const chunks: Uint8Array[] = [];
            for await (const chunk of decodeFrameStream(respBody, keys.aead, keys.s2cPrefix, ad)) {
                chunks.push(chunk);
            }
            const inner = parseInnerStatus(resp.headers, resp.status);
            return { status: inner, sealed: true, body: concat(chunks), headers: resp.headers };
        }

        const sealed = decodeSealed(respBody);
        const respNonce = makeNonce(keys.s2cPrefix, sealed.ctr);
        const pt = new Uint8Array(
            await crypto.subtle.decrypt(
                { name: 'AES-GCM', iv: respNonce as BufferSource, additionalData: ad as BufferSource },
                keys.aead,
                sealed.ct as BufferSource,
            ),
        );
        // Track expected ctr for replay rejection on subsequent responses,
        // only while the session is the one this reply belongs to: a reply
        // from before a rebind must not move the new session's counter.
        if (this.sessionId === sessionId && sealed.ctr >= this.s2cCtr) {
            this.s2cCtr = sealed.ctr + 1n;
        }
        // The relay always answers 200 outside; the app's own status rides
        // X-Privasys-Inner-Status, as on the stream path.
        return { status: parseInnerStatus(resp.headers, resp.status), sealed: true, body: pt, headers: resp.headers };
    }

    /**
     * Silent rebind: replace this session's keys + sessionId in place
     * by re-bootstrapping against the enclave with a wallet-issued
     * EncAuth voucher. Returns true on success.
     *
     * Failures are swallowed (returns false) so the original 401
     * propagates unchanged to the caller, who can then trigger a
     * fresh wallet ceremony.
     */
    private tryRebind(): Promise<boolean> {
        if (this.rebindRefused) return Promise.resolve(false);
        // Coalesce: every request that hits the unsealed 401 at the same
        // moment (a page load fires several in parallel) shares ONE
        // voucher-backed bootstrap. Each bootstrap counts against the
        // enclave's per-session rebind budget (six a minute), so one rebind
        // per burst is the difference between a silent recovery and a
        // rate-limited failure the app can only surface as a sign-out.
        if (!this.rebindInFlight) {
            const done = this.rebindOnce().finally(() => {
                if (this.rebindInFlight === done) this.rebindInFlight = null;
            });
            this.rebindInFlight = done;
        }
        return this.rebindInFlight;
    }

    private setState(state: SealedSessionState): void {
        if (this.lastState.status === state.status && this.lastState.reason === state.reason) return;
        this.lastState = state;
        try {
            this.onStateChange?.(state);
        } catch {
            /* a listener's error is not the session's */
        }
    }

    private async rebindOnce(): Promise<boolean> {
        if (!this.getEncAuth) return false;
        this.setState({ status: 'recovering' });
        let handshake = await bootstrapWithEncAuth(this.host, this.getEncAuth, this.fetchImpl, this.requireSealedHeaders);
        const rateLimitWaits = [...REBIND_RATE_LIMIT_WAITS_MS];
        const unavailableWaits = [...this.rebindUnavailableWaitsMs];
        while (!handshake.ok) {
            const wait = handshake.error === 'rate-limited' ? rateLimitWaits.shift()
                : handshake.error === 'unavailable' ? unavailableWaits.shift()
                : undefined;
            if (wait === undefined) break;
            this.setState({ status: 'recovering', reason: handshake.error });
            await new Promise((r) => setTimeout(r, wait));
            handshake = await bootstrapWithEncAuth(this.host, this.getEncAuth, this.fetchImpl, this.requireSealedHeaders);
        }
        if (!handshake.ok) {
            if (handshake.error === 'headers-not-sealed') {
                this.headersRefused = true;
                this.rebindRefused = true;
                this.setState({ status: 'headers-not-sealed', reason: 'headers-not-sealed' });
            } else if (handshake.error === 'rejected' || handshake.error === 'no-voucher') {
                this.rebindRefused = true;
                this.setState({ status: 'reapproval-required', reason: handshake.reason ?? handshake.error });
            } else {
                this.downgraded = handshake.error === 'downgraded';
                this.setState({ status: 'recovering', reason: handshake.error });
            }
            return false;
        }

        try {
            await this.adoptHandshake(handshake);
            this.downgraded = false;
            this.setState({ status: 'ok' });
            return true;
        } catch {
            this.setState({ status: 'recovering', reason: 'unavailable' });
            return false;
        }
    }

    /** Convenience for JSON responses. */
    async json<T = unknown>(method: string, path: string, body?: unknown, init?: RequestInit): Promise<T> {
        const r = await this.request(method, path, body, init);
        if (r.status >= 400) {
            throw new Error(`PrivasysSession ${method} ${path}: ${r.status}`);
        }
        return JSON.parse(new TextDecoder().decode(r.body)) as T;
    }

    /**
     * Open a sealed, bidirectional WebSocket to the enclave app at `path`.
     *
     * Every application message — in either direction — is a BINARY frame
     * carrying one AES-GCM sealed envelope under this session's key, so the
     * TLS-terminating gateway (which relays the WebSocket to the enclave)
     * never sees plaintext. The enclave relay unseals client frames before
     * handing them to the app's own WebSocket and seals the app's frames on
     * the way back.
     *
     * Because a browser `WebSocket` cannot set an Authorization header, the
     * session id rides as the second advertised subprotocol, followed by a
     * fresh random stream id (`[marker, sessionId, streamHex]`). The
     * gateway terminates the socket and relays it as one multiplexed
     * stream over its pooled enclave leg; each stream runs on its OWN
     * keystream (streamHex folded into the HKDF info and AAD), so a
     * session can hold many concurrent WebSockets and reopen freely.
     *
     * Unlike `request`/`stream`, a WebSocket cannot be silently rebound: if
     * the session is evicted the enclave closes the socket, surfaced via
     * `onClose`. Callers recover by re-establishing the session (a fresh
     * voucher resume / ceremony) and opening a new WebSocket.
     *
     * @param path Absolute path (must start with '/'), e.g. `/v1/live`.
     */
    openWebSocket(path: string, opts?: OpenWebSocketOptions): SealedWebSocket {
        if (!path.startsWith('/')) {
            throw new Error('openWebSocket: path must start with "/"');
        }
        const WS = opts?.WebSocketImpl ?? (globalThis as { WebSocket?: typeof WebSocket }).WebSocket;
        if (!WS) {
            throw new Error('openWebSocket: no WebSocket implementation available (pass opts.WebSocketImpl)');
        }
        // Refuse what cannot be sealed here, not when the socket opens.
        const target = wire.targetOf(this.host, path);
        const headers = wire.requestHeaders(opts?.headers, false);
        return new SealedWebSocketImpl({
            connect: () => {
                // One socket, one session: a request can rebind this session
                // while the socket opens.
                const { sessionId, keys } = this;
                if (!keys.v2) this.assertV1Allowed();
                const streamHex = newStreamHex();
                const url = `wss://${this.host}${keys.v2 ? target.path : path}`;
                const ws = new WS(url, [SEALED_WS_SUBPROTOCOL, sessionId, streamHex, ...(opts?.protocols ?? [])]);
                ws.binaryType = 'arraybuffer';
                return {
                    ws,
                    keys: () => (keys.v2
                        ? streamKeysV2(keys.v2, sessionId, streamHex, target, headers)
                        : streamKeysV1(keys, sessionId, streamHex, path)),
                };
            },
            // A socket the enclave refused because it forgot the session is
            // the socket-shaped unsealed 401: run the same coalesced,
            // state-reporting rebind, then re-open on the new session.
            rebind: () => this.tryRebind(),
        });
    }

    /**
     * Sends a sealed request and returns a stream of decrypted plaintext
     * chunks. Use for SSE / chunked endpoints; for one-shot calls use
     * {@link request}. The returned object carries the inner HTTP status
     * (decoded from `X-Privasys-Inner-Status`) and a ReadableStream of the
     * decrypted body bytes.
     */
    async stream(method: string, path: string, body?: unknown, init?: RequestInit): Promise<SealedStreamResponse> {
        return this.withResend((attempt) => this.streamOnce(method, path, body, init, attempt));
    }

    private async streamOnce(method: string, path: string, body: unknown, init: RequestInit | undefined, attempt: Attempt): Promise<SealedStreamResponse> {
        if (this.keys.v2) return this.streamV2(this.keys.v2, method, path, body, init, attempt);
        const upperMethod = method.toUpperCase();
        // One stream, one session (see requestOnce): a rebind mid-flight must
        // not change the keys this stream's frames are opened with.
        const sessionId = this.sessionId;
        const keys = this.keys;
        const ad = encodeAD(upperMethod, path, sessionId);

        const plaintext = serializePlaintext(body);
        const resp = await this.inOrder(async () => {
            this.assertV1Allowed();
            const ctr = this.c2sCtr++;
            attempt.sent = { sessionId, ctr, at: now() };
            const nonce = makeNonce(keys.c2sPrefix, ctr);
            const ct = new Uint8Array(
                await crypto.subtle.encrypt(
                    { name: 'AES-GCM', iv: nonce as BufferSource, additionalData: ad as BufferSource },
                    keys.aead,
                    plaintext as BufferSource,
                ),
            );
            const reqBody = encodeSealed({ v: 1, ctr, ct });

            const headers = new Headers(init?.headers);
            headers.set('Content-Type', SEALED_CONTENT_TYPE);
            headers.set('Authorization', `${SESSION_AUTH_SCHEME} ${sessionId}`);

            // fetch forbids a body on GET/HEAD, so for those methods the (tiny —
            // empty-plaintext) envelope travels in the X-Privasys-Sealed header
            // instead. The AAD already binds the real method and path, so the
            // header envelope cannot be replayed onto another route or verb.
            const bodyless = upperMethod === 'GET' || upperMethod === 'HEAD';
            if (bodyless) headers.set(SEALED_ENVELOPE_HEADER, base64UrlEncode(reqBody));

            const url = `https://${this.host}${path}`;
            return this.fetchImpl(url, {
                ...init,
                method: upperMethod,
                headers,
                ...(bodyless ? {} : { body: reqBody as BodyInit }),
            });
        });

        const respCT = resp.headers.get('content-type') ?? '';
        if (!isSealedAnswer(respCT)) {
            discard(resp);
            return { status: recoveryStatus(resp.status), sealed: false, headers: new Headers(), body: streamOf() };
        }
        // An answer to HEAD has no body (fetch drops it), so nothing to open:
        // only the app's status, which rides X-Privasys-Inner-Status.
        if (upperMethod === 'HEAD') {
            discard(resp);
            return { status: parseInnerStatus(resp.headers, resp.status), sealed: true, headers: resp.headers, body: streamOf() };
        }
        if (!respCT.startsWith(SEALED_STREAM_CONTENT_TYPE)) {
            // The relay answered with a single envelope: a one-chunk stream.
            const env = decodeSealed(new Uint8Array(await resp.arrayBuffer()));
            const respNonce = makeNonce(keys.s2cPrefix, env.ctr);
            const pt = new Uint8Array(
                await crypto.subtle.decrypt(
                    { name: 'AES-GCM', iv: respNonce as BufferSource, additionalData: ad as BufferSource },
                    keys.aead,
                    env.ct as BufferSource,
                ),
            );
            return { status: parseInnerStatus(resp.headers, resp.status), sealed: true, headers: resp.headers, body: streamOf(pt) };
        }

        const aead = keys.aead;
        const s2cPrefix = keys.s2cPrefix;
        const reader = resp.body!.getReader();
        const status = parseInnerStatus(resp.headers, resp.status);
        const iter = decodeFrameReader(reader, aead, s2cPrefix, ad);
        return { status, sealed: true, headers: resp.headers, body: streamFrom(iter, reader) };
    }
}

export interface SealedStreamResponse {
    status: number;
    /** As in {@link SealedResponse}. */
    sealed: boolean;
    headers: Headers;
    body: ReadableStream<Uint8Array>;
}

export interface SealedResponse {
    status: number;
    /** False when the answer was not sealed, so not the app's: only its status
     *  (401, 403, 429 or 5xx) is given, with no body and no headers. */
    sealed: boolean;
    body: Uint8Array;
    headers: Headers;
}

export interface OpenWebSocketOptions {
    /** WebSocket implementation to use (default: `globalThis.WebSocket`).
     *  Inject for Node or tests — e.g. the `ws` package's `WebSocket`. */
    WebSocketImpl?: typeof WebSocket;
    /** Extra subprotocols advertised AFTER the reserved marker + session id.
     *  Rarely needed; the app rarely negotiates a subprotocol through the
     *  sealed relay. */
    protocols?: string[];
    /** Headers for the app's own WebSocket. They are sealed, so they reach it
     *  on wire version 2 only. */
    headers?: HeadersInit;
}

/**
 * A sealed, message-oriented WebSocket. `send` accepts bytes / string / JSON
 * and seals each into one binary frame; `onMessage` delivers decrypted
 * plaintext bytes. Frames are counter-ordered per direction; a replayed or
 * out-of-order inbound frame is rejected (it closes the socket with an error).
 */
export interface SealedWebSocket {
    /** Resolves when the socket is open (the relay accepted the sealed
     *  subprotocol); rejects if it closes or errors before opening. */
    readonly ready: Promise<void>;
    /** True once open and not yet closing/closed. */
    readonly open: boolean;
    /** Seal and send one application message. Calls made before the socket
     *  opens are queued and flushed, in order, once it opens. */
    send(data: Uint8Array | ArrayBuffer | string | object): void;
    /** Register a decrypted-message handler. Returns an unsubscribe fn. */
    onMessage(cb: (data: Uint8Array) => void): () => void;
    /** Register a close handler. */
    onClose(cb: (info: { code: number; reason: string; wasClean: boolean }) => void): void;
    /** Register an error handler: a transport error, or an inbound frame that
     *  failed to decrypt or violated ordering (the latter also closes). */
    onError(cb: (err: Error) => void): void;
    /** Initiate a clean close. */
    close(code?: number, reason?: string): void;
}

/** What a SealedWebSocketImpl needs from its parent session. */
interface SealedWSConfig {
    /** Opens a socket for a fresh stream on the current session. */
    connect: () => { ws: WebSocket; keys: () => Promise<StreamKeys> };
    /** Re-establishes the session when the enclave refused the socket for
     *  having forgotten it; false when it could not (the app is told through
     *  the session state). */
    rebind: () => Promise<boolean>;
}

function newStreamHex(): string {
    const bytes = crypto.getRandomValues(new Uint8Array(8));
    return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

/** The enclave's close for a socket on a session it no longer knows (mux.go
 *  answers the OPEN with a policy-violation close naming the session). */
function isSessionRefused(ev: CloseEvent): boolean {
    return ev.code === 1008 && /unknown or expired session/i.test(ev.reason ?? '');
}

/** How one stream seals and opens its frames, fixed once its socket is open. */
interface StreamKeys {
    /** The plaintext of the first frame. */
    open: Uint8Array;
    seal: (plaintext: Uint8Array, ctr: bigint) => Promise<Uint8Array>;
    unseal: (frame: Uint8Array) => Promise<{ ctr: bigint; plaintext: Uint8Array }>;
    /** Whether the enclave's counters follow each other without a gap. */
    contiguous: boolean;
}

async function streamKeysV1(session: DerivedKeys, sessionId: string, streamHex: string, path: string): Promise<StreamKeys> {
    const enc = new TextEncoder();
    const derive = async (label: string) => new Uint8Array(
        await crypto.subtle.deriveBits(
            {
                name: 'HKDF',
                hash: 'SHA-256',
                salt: session.sessionSalt as BufferSource,
                info: enc.encode(`${label}/${streamHex}`) as BufferSource,
            },
            session.hkdfIkm,
            32,
        ),
    );
    const c2sPrefix = await derive(DIR_WS_C2S_LABEL);
    const s2cPrefix = await derive(DIR_WS_S2C_LABEL);
    const ad = enc.encode(`WS:${path}:${sessionId}:${streamHex}`);
    return {
        open: enc.encode('open'),
        contiguous: false,
        seal: async (pt, ctr) => encodeSealed({
            v: 1, ctr,
            ct: new Uint8Array(await crypto.subtle.encrypt(
                { name: 'AES-GCM', iv: makeNonce(c2sPrefix, ctr) as BufferSource, additionalData: ad as BufferSource },
                session.aead,
                pt as BufferSource,
            )),
        }),
        unseal: async (frame) => {
            const env = decodeSealed(frame);
            return {
                ctr: env.ctr,
                plaintext: new Uint8Array(await crypto.subtle.decrypt(
                    { name: 'AES-GCM', iv: makeNonce(s2cPrefix, env.ctr) as BufferSource, additionalData: ad as BufferSource },
                    session.aead,
                    env.ct as BufferSource,
                )),
            };
        },
    };
}

async function streamKeysV2(
    session: wire.WireKeys, sessionId: string, streamHex: string,
    { path, target }: { path: string; target: string }, headers: wire.SealedHeader[],
): Promise<StreamKeys> {
    const { c2s, s2c } = await session.stream(streamHex);
    const aad = wire.aad.ws(path, sessionId, streamHex);
    return {
        open: wire.encodeSocketOpen(target, headers),
        contiguous: true,
        seal: async (pt, ctr) => {
            const frame = await wire.seal(c2s, ctr, pt, aad);
            if (ctr === 0n && frame.byteLength > wire.MAX_WS_OPEN_BYTES) {
                throw new Error('sealed websocket: the path and headers are too large');
            }
            return frame;
        },
        unseal: (frame) => wire.open(s2c, frame, aad),
    };
}

/**
 * Sealed-WebSocket implementation. Sealing (outbound) and unsealing (inbound)
 * are async (WebCrypto), but each direction's counter MUST advance in
 * send / receive order, so both are serialised through a per-direction promise
 * chain.
 *
 * Every stream has its own keystream, and an AAD that names the path, the
 * session and the stream. The SDK's first frame is the sealed stream open
 * (ctr 0), which authenticates that tuple end-to-end through the gateway's
 * mux; its plaintext is "open", or on wire version 2 the target and headers;
 * the enclave's first frame is the sealed ack (ctr 0, plaintext "ack"),
 * which resolves `ready`. Application data flows from ctr 1 in both
 * directions, strictly monotonic.
 *
 * Sends wait for the ack: a socket can be refused after its open, and what
 * was queued then goes out on the next one. Inbound frames are opened with
 * the keys of the socket they came on.
 */
class SealedWebSocketImpl implements SealedWebSocket {
    readonly ready: Promise<void>;
    private resolveReady!: () => void;
    private rejectReady!: (e: Error) => void;
    private readyPending = true;

    /** The keys of the stream the enclave acknowledged. */
    private readonly keys: Promise<StreamKeys>;
    private resolveKeys!: (m: StreamKeys) => void;
    private rejectKeys!: (e: Error) => void;
    private keysPending = true;

    private msgIdx = 0n; // logical outbound message index (assigned at enqueue)
    private s2cCtr = 0n;
    private ackSeen = false;
    private opened = false;
    private closedLocally = false;
    private outChain: Promise<void> = Promise.resolve();
    private inChain: Promise<void> = Promise.resolve();

    private readonly msgCbs = new Set<(d: Uint8Array) => void>();
    private readonly closeCbs = new Set<(i: { code: number; reason: string; wasClean: boolean }) => void>();
    private readonly errCbs = new Set<(e: Error) => void>();

    private ws: WebSocket;
    /** One transparent re-open per socket, after a rebind. */
    private reopened = false;
    private reopening = false;

    constructor(private readonly cfg: SealedWSConfig) {
        this.ready = new Promise<void>((resolve, reject) => {
            this.resolveReady = resolve;
            this.rejectReady = reject;
        });
        this.keys = new Promise<StreamKeys>((resolve, reject) => {
            this.resolveKeys = resolve;
            this.rejectKeys = reject;
        });
        // Rejections that no caller awaits must not surface as unhandled;
        // the close/error callbacks carry the signal too.
        this.ready.catch(() => undefined);
        this.keys.catch(() => undefined);
        this.ws = this.attach(cfg.connect());
    }

    private attach({ ws, keys }: ReturnType<SealedWSConfig['connect']>): WebSocket {
        let stream: Promise<StreamKeys | null> = Promise.resolve(null);
        ws.onopen = () => {
            this.opened = true;
            stream = this.openStream(ws, keys);
        };
        ws.onmessage = (ev: MessageEvent) => this.onWireMessage(ws, ev, stream);
        ws.onerror = () => this.emitError(new Error('sealed websocket transport error'));
        ws.onclose = (ev: CloseEvent) => {
            // The enclave forgot the session: rebind (coalesced with any
            // request doing the same) and re-open on the new session, once.
            // Queued sends stay queued: `keys` is left pending until a stream
            // is acknowledged, so nothing is lost or reordered.
            if (this.readyPending && !this.closedLocally && !this.reopened && isSessionRefused(ev)) {
                this.reopened = true;
                this.reopening = true;
                void this.reopen(ev);
                return;
            }
            this.finishClose(ev);
        };
        return ws;
    }

    private async reopen(refusal: CloseEvent): Promise<void> {
        const rebound = await this.cfg.rebind().catch(() => false);
        if (!rebound || this.closedLocally) {
            this.finishClose(refusal);
            return;
        }
        this.opened = false;
        this.ws = this.attach(this.cfg.connect());
        this.reopening = false;
    }

    private finishClose(ev: { code: number; reason: string; wasClean: boolean }): void {
        if (this.keysPending) {
            this.keysPending = false;
            this.rejectKeys(new Error(`sealed websocket closed (code ${ev.code})`));
        }
        if (this.readyPending) {
            this.readyPending = false;
            this.rejectReady(new Error(`sealed websocket closed before ready (code ${ev.code}${ev.reason ? `: ${ev.reason}` : ''})`));
        }
        for (const cb of this.closeCbs) {
            try { cb({ code: ev.code, reason: ev.reason, wasClean: ev.wasClean }); } catch { /* isolate */ }
        }
    }

    /** Derive the stream's keys and send its sealed open. Null when the
     *  stream cannot go on. */
    private async openStream(ws: WebSocket, deriveKeys: () => Promise<StreamKeys>): Promise<StreamKeys | null> {
        try {
            if (ws.protocol !== SEALED_WS_SUBPROTOCOL) {
                throw new Error(`sealed websocket: server did not accept the sealed subprotocol (got ${JSON.stringify(ws.protocol)})`);
            }
            const keys = await deriveKeys();
            // Sealed stream open (ctr 0): authenticates the
            // (path, session, stream) tuple end-to-end — the gateway's
            // routing header only works if the enclave derives the same
            // AAD and keystream from it.
            const openFrame = await keys.seal(keys.open, 0n);
            // Closed meanwhile: its close event decides what happens next.
            if (ws.readyState !== 1) return null;
            ws.send(openFrame.buffer as ArrayBuffer);
            return keys;
        } catch (e) {
            const err = e instanceof Error ? e : new Error('sealed websocket: open failed');
            this.emitError(err);
            this.close(1002, 'open failed');
            return null;
        }
    }

    /** The enclave acknowledged the stream: what was queued may go. */
    private settleReady(keys: StreamKeys): void {
        if (this.keysPending) {
            this.keysPending = false;
            this.resolveKeys(keys);
        }
        if (this.readyPending) {
            this.readyPending = false;
            this.resolveReady();
        }
    }

    get open(): boolean {
        return this.opened && !this.closedLocally && this.ws.readyState === 1 /* OPEN */;
    }

    send(data: Uint8Array | ArrayBuffer | string | object): void {
        if (this.closedLocally) throw new Error('sealed websocket is closed');
        const plaintext = serializePlaintext(data);
        // Assign the message index at ENQUEUE time so on-wire order matches
        // call order even though sealing resolves asynchronously. Wire
        // counter = index + 1: ctr 0 is the sealed stream open.
        const idx = this.msgIdx++;
        this.outChain = this.outChain.then(async () => {
            if (this.closedLocally) return;
            let k: StreamKeys;
            try { k = await this.keys; } catch { return; }
            let frame: Uint8Array;
            try {
                frame = await k.seal(plaintext, idx + 1n);
            } catch (e) {
                this.emitError(e instanceof Error ? e : new Error('sealed websocket: encrypt failed'));
                return;
            }
            if (this.ws.readyState !== 1) return;
            this.ws.send(frame.buffer as ArrayBuffer);
        });
        // Chain errors are reported via emitError; keep the chain alive.
        this.outChain = this.outChain.catch(() => undefined);
    }

    private onWireMessage(ws: WebSocket, ev: MessageEvent, stream: Promise<StreamKeys | null>): void {
        const raw = ev.data;
        if (typeof raw === 'string') {
            this.emitError(new Error('sealed websocket: text frame rejected (binary sealed frames only)'));
            this.close(1003, 'binary frames only');
            return;
        }
        this.inChain = this.inChain.then(async () => {
            if (this.closedLocally) return;
            const k = await stream;
            if (!k) return;
            let plaintext: Uint8Array;
            try {
                const bytes = raw instanceof ArrayBuffer ? new Uint8Array(raw) : new Uint8Array(await (raw as Blob).arrayBuffer());
                const frame = await k.unseal(bytes);
                // The enclave refused this socket meanwhile: its frames say
                // nothing about the one that takes its place.
                if (this.reopening || ws !== this.ws) return;
                // Strict monotonic replay/reorder rejection, matching the HTTP
                // transport: accept only a counter at or beyond the next
                // expected value and advance past it. On version 2 a gap is
                // refused too: the gateway dropped a frame.
                if (frame.ctr < this.s2cCtr || (k.contiguous && frame.ctr !== this.s2cCtr)) {
                    throw new Error(`sealed websocket: replayed/out-of-order frame (ctr ${frame.ctr}, expected ${this.s2cCtr})`);
                }
                plaintext = frame.plaintext;
                this.s2cCtr = frame.ctr + 1n;
                if (!this.ackSeen) {
                    // The enclave's first frame must be the sealed stream
                    // ack (ctr 0, "ack"); it resolves `ready` and is not an
                    // application message.
                    if (frame.ctr !== 0n || new TextDecoder().decode(plaintext) !== 'ack') {
                        throw new Error('sealed websocket: invalid stream ack');
                    }
                    this.ackSeen = true;
                    this.settleReady(k);
                    return;
                }
            } catch (e) {
                this.emitError(e instanceof Error ? e : new Error('sealed websocket: decrypt failed'));
                this.close(1002, 'protocol error');
                return;
            }
            for (const cb of this.msgCbs) {
                try { cb(plaintext); } catch { /* isolate listener errors */ }
            }
        }).catch(() => undefined);
    }

    onMessage(cb: (d: Uint8Array) => void): () => void {
        this.msgCbs.add(cb);
        return () => this.msgCbs.delete(cb);
    }
    onClose(cb: (i: { code: number; reason: string; wasClean: boolean }) => void): void {
        this.closeCbs.add(cb);
    }
    onError(cb: (e: Error) => void): void {
        this.errCbs.add(cb);
    }

    close(code = 1000, reason = ''): void {
        this.closedLocally = true;
        if (this.keysPending) {
            this.keysPending = false;
            this.rejectKeys(new Error('sealed websocket closed by caller'));
        }
        if (this.readyPending) {
            this.readyPending = false;
            this.rejectReady(new Error('sealed websocket closed by caller'));
        }
        try { this.ws.close(code, reason); } catch { /* already closing */ }
    }

    private emitError(err: Error): void {
        for (const cb of this.errCbs) {
            try { cb(err); } catch { /* isolate */ }
        }
    }
}

// -----------------------------------------------------------------------------
// helpers
// -----------------------------------------------------------------------------

/**
 * Run an EncAuth-vouched bootstrap against the enclave: generate a fresh
 * ephemeral SDK keypair, get the voucher for that key, POST both, and return
 * the handshake inputs. Shared by silent rebind (`tryRebind`) and cold
 * resume (`PrivasysSession.resume`).
 *
 * `rejected` means the enclave actively refused the voucher — the
 * measurement, app workload or enclave identity changed and a wallet
 * ceremony is required. When the enclave says WHY (`encauth_reject` in
 * the bootstrap body, mirrored in `X-Privasys-Reason` for non-browser
 * clients — the gateway's CORS does not expose custom headers to
 * browser JS), `reason` carries the stable token so the UI can explain
 * the wake: `workload-changed` (the app was updated), `enc-changed`
 * (the hosting platform changed), `voucher-expired`, `voucher-invalid`.
 * `no-voucher` means there is none to use. `unavailable` is a transport/parse
 * failure, for the voucher too, or an answer from a host that is not ready to
 * judge it (see isBootstrapUnavailable): worth retrying, with nothing for the
 * holder to approve yet.
 */
async function bootstrapWithEncAuth(
    host: string,
    getEncAuth: GetEncAuth,
    fetchImpl: typeof fetch,
    requireSealedHeaders: RequireSealedHeaders = () => false,
): Promise<
    | { ok: true; sessionId: string; encPub: string; sdkPrivateKey: CryptoKey; v2Voucher?: Uint8Array }
    | { ok: false; error: 'no-voucher' | 'rejected' | 'unavailable' | 'rate-limited' | 'downgraded' | 'headers-not-sealed'; reason?: EncAuthRejectReason }
> {
    try {
        const sdkKeyPair = (await crypto.subtle.generateKey(
            { name: 'ECDH', namedCurve: 'P-256' },
            false,
            ['deriveBits'],
        )) as CryptoKeyPair;
        const sdkPubRaw = new Uint8Array(await crypto.subtle.exportKey('raw', sdkKeyPair.publicKey));
        const sdkPubB64 = base64UrlEncode(sdkPubRaw);
        const env = await getEncAuth(sdkPubRaw);
        if (!env) return { ok: false, error: 'no-voucher' };

        const url = `https://${host}${INIT_PATH}`;
        const resp = await fetchImpl(url, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ sdk_pub: sdkPubB64, encauth: env }),
        });
        // The enclave budgets voucher-backed bootstraps per session (a fixed
        // one-minute window); a 429 is "try again shortly", not a refusal.
        if (resp.status === 429) return { ok: false, error: 'rate-limited' };
        if (isBootstrapUnavailable(resp.status)) return { ok: false, error: 'unavailable' };
        if (!resp.ok) return { ok: false, error: 'rejected' };

        const data = (await resp.json()) as {
            session_id: string;
            enc_pub: string;
            sub?: string;
            encauth_reject?: string;
            wire?: unknown;
        };
        // If the enclave couldn't accept the voucher it reports the stable
        // reason in the body (readable regardless of CORS) and falls
        // through to the legacy random-id path. Header fallback covers
        // non-browser fetch implementations against older enclaves.
        const reason = parseRejectReason(
            data.encauth_reject ?? resp.headers.get('X-Privasys-Reason') ?? undefined,
        );
        if (reason || resp.headers.get('X-Privasys-EncAuth-Reject')) {
            return { ok: false, error: 'rejected', reason };
        }
        // A voucher-backed bootstrap that the enclave accepted always
        // carries the authenticated subject. Its absence means the voucher
        // was NOT consumed (e.g. an enclave that predates the reject-reason
        // body field refused it, and the gateway's CORS hid the header):
        // adopting the session would leave the app unauthenticated, so
        // treat it as a refusal and fall back to a wallet ceremony.
        if (!data.sub) return { ok: false, error: 'rejected' };
        if (!data.session_id || !data.enc_pub) return { ok: false, error: 'rejected' };

        // SECURITY: pin the response enc_pub to the wallet-attested
        // enc_pub carried (and signed) inside the voucher. The bootstrap
        // endpoint is exempt from sealed transport, so this response
        // crosses the gateway-terminated leg in the clear. Without this
        // check a malicious intermediary could substitute its own
        // enc_pub, the SDK would derive K against it, and the "sealed"
        // session would be readable by that intermediary — defeating the
        // whole point of session relay. In the honest path the enclave
        // only accepts the voucher when its own identity equals the
        // bound enc_pub, so the genuine response always matches.
        let boundEncPub: Uint8Array;
        try {
            boundEncPub = extractVoucherEncPub(env.payload);
        } catch {
            return { ok: false, error: 'rejected' };
        }
        let respEncPub: Uint8Array;
        try {
            respEncPub = base64UrlDecode(data.enc_pub);
        } catch {
            return { ok: false, error: 'rejected' };
        }
        if (!bytesEqual(respEncPub, boundEncPub)) {
            return { ok: false, error: 'rejected' };
        }

        // The gateway can take `wire` out of this answer, so version 1 shows.
        const offersV2 = Array.isArray(data.wire) && data.wire.includes(2);
        // A page can require version 2. This comes after a refused voucher,
        // which gets no `wire` either and needs a new approval, not this.
        if (!offersV2 && requireSealedHeaders()) return { ok: false, error: 'headers-not-sealed' };
        if (offersV2) v2Hosts.add(host);
        else if (v2Hosts.has(host)) return { ok: false, error: 'downgraded' };
        else warnV1(host);
        return {
            ok: true, sessionId: data.session_id, encPub: data.enc_pub, sdkPrivateKey: sdkKeyPair.privateKey,
            ...(offersV2 ? { v2Voucher: base64UrlDecode(env.payload) } : {}),
        };
    } catch {
        return { ok: false, error: 'unavailable' };
    }
}

const v1Hosts = new Set<string>();

function warnV1(host: string): void {
    if (v1Hosts.has(host)) return;
    v1Hosts.add(host);
    console.warn(`Privasys: ${host} uses sealed sessions version 1, which does not seal request headers`);
}

/**
 * Extract the wallet-attested `enc_pub` (SEC1 uncompressed, 65 bytes)
 * from an EncAuth voucher payload (base64url canonical CBOR, integer
 * keys 1..10 ascending — crypto-contract §8.1; enc_pub is key 6). Strict
 * walk: rejects anything that is not the expected map shape. Used to
 * pin the enclave identity the silent-rebind / resume session is keyed
 * against. Throws on any malformation.
 */
function extractVoucherEncPub(payloadB64: string): Uint8Array {
    const buf = base64UrlDecode(payloadB64);
    let off = 0;
    if (buf[off] !== 0xaa) throw new Error('encauth payload: expected map(10)');
    off += 1;
    let encPub: Uint8Array | null = null;
    for (let i = 0; i < 10; i++) {
        const [key, kOff] = readUint(buf, off);
        off = kOff;
        const major = buf[off] >> 5;
        if (major === 0) {
            const [, o] = readUint(buf, off);
            off = o;
        } else if (major === 2) {
            const [b, o] = readByteString(buf, off);
            off = o;
            if (key === 6n) encPub = b;
        } else if (major === 3) {
            const [, o] = readTextString(buf, off);
            off = o;
        } else {
            throw new Error('encauth payload: unexpected major type');
        }
    }
    if (!encPub || encPub.byteLength !== 65 || encPub[0] !== 0x04) {
        throw new Error('encauth payload: missing or malformed enc_pub');
    }
    return encPub;
}

function isSealedAnswer(contentType: string): boolean {
    return contentType.startsWith(SEALED_CONTENT_TYPE) || contentType.startsWith(SEALED_STREAM_CONTENT_TYPE);
}

/**
 * The status of an answer that is not sealed. Such an answer is not the
 * app's: the relay gives it before it has opened the request, or the gateway
 * does, and a gateway that tampers could write anything in it. So only the
 * few statuses a caller recovers from reach it; any other is a transport
 * error.
 */
function recoveryStatus(status: number): number {
    if (status === 401 || status === 403 || status === 429 || status >= 500) return status;
    throw new UnsealedAnswerError(status);
}

/** Drop a response nobody will read. */
function discard(resp: Response): void {
    resp.body?.cancel().catch(() => undefined);
}

/**
 * The decrypted chunks as a stream. Each `pull()` takes exactly one sealed
 * frame, so every chunk reaches the caller as soon as the network produces it
 * (the frame's postMessage bridge forwards one `stream-chunk` per frame).
 * Draining the iterator inside one pull would deliver SSE and token streams in
 * bursts.
 */
function streamFrom(iter: AsyncGenerator<Uint8Array>, reader: ReadableStreamDefaultReader<Uint8Array>): ReadableStream<Uint8Array> {
    return new ReadableStream<Uint8Array>({
        async pull(controller) {
            try {
                const { value, done } = await iter.next();
                if (done) controller.close();
                else controller.enqueue(value);
            } catch (e) {
                controller.error(e);
                // The rest is of no use: do not keep the connection open.
                reader.cancel(e).catch(() => undefined);
            }
        },
        cancel(reason) {
            // Best-effort: the stream is being torn down, so nobody can see
            // an error here.
            iter.return?.(undefined).catch(() => undefined);
            reader.cancel(reason).catch(() => undefined);
        },
    });
}

function streamOf(...chunks: Uint8Array[]): ReadableStream<Uint8Array> {
    return new ReadableStream<Uint8Array>({
        start(controller) {
            for (const c of chunks) controller.enqueue(c);
            controller.close();
        },
    });
}

function serializePlaintext(body: unknown): Uint8Array {
    if (body == null) return new Uint8Array(0);
    if (body instanceof Uint8Array) return body;
    if (body instanceof ArrayBuffer) return new Uint8Array(body);
    if (typeof body === 'string') return new TextEncoder().encode(body);
    return new TextEncoder().encode(JSON.stringify(body));
}

function encodeAD(method: string, path: string, sessionId: string): Uint8Array {
    return new TextEncoder().encode(`${method}:${path}:${sessionId}`);
}

function makeNonce(prefix: Uint8Array, ctr: bigint): Uint8Array {
    const nonce = new Uint8Array(12);
    nonce.set(prefix.subarray(0, 4), 0);
    const view = new DataView(nonce.buffer);
    view.setBigUint64(4, ctr, false); // big-endian
    return nonce;
}

function parseInnerStatus(headers: Headers, fallback: number): number {
    const v = headers.get('x-privasys-inner-status');
    if (!v) return fallback;
    const n = parseInt(v, 10);
    return Number.isFinite(n) && n > 0 ? n : fallback;
}

/**
 * Decode a complete sealed-stream byte buffer into a series of decrypted
 * plaintext chunks. Used by request() when the response is a stream that
 * has already been fully buffered.
 */
async function* decodeFrameStream(
    buf: Uint8Array,
    aead: CryptoKey,
    s2cPrefix: Uint8Array,
    ad: Uint8Array,
): AsyncGenerator<Uint8Array> {
    let off = 0;
    while (off + 4 <= buf.byteLength) {
        const len = new DataView(buf.buffer, buf.byteOffset + off, 4).getUint32(0, false);
        off += 4;
        if (len === 0) return;
        if (off + len > buf.byteLength) throw new Error('sealed-stream: truncated frame');
        const env = decodeSealed(buf.subarray(off, off + len));
        off += len;
        const nonce = makeNonce(s2cPrefix, env.ctr);
        const pt = new Uint8Array(
            await crypto.subtle.decrypt(
                { name: 'AES-GCM', iv: nonce as BufferSource, additionalData: ad as BufferSource },
                aead,
                env.ct as BufferSource,
            ),
        );
        yield pt;
    }
}

/**
 * Decode an in-flight sealed-stream from a ReadableStream<Uint8Array> reader.
 * Yields each decrypted plaintext chunk as soon as a full frame is available.
 */
async function* decodeFrameReader(
    reader: ReadableStreamDefaultReader<Uint8Array>,
    aead: CryptoKey,
    s2cPrefix: Uint8Array,
    ad: Uint8Array,
): AsyncGenerator<Uint8Array> {
    let buf: Uint8Array<ArrayBufferLike> = new Uint8Array(0);
    for (;;) {
        // Need 4 bytes for length.
        while (buf.byteLength < 4) {
            const { value, done } = await reader.read();
            if (done) {
                if (buf.byteLength === 0) return;
                throw new Error('sealed-stream: truncated length header');
            }
            buf = concat([buf, value]);
        }
        const len = new DataView(buf.buffer, buf.byteOffset, 4).getUint32(0, false);
        if (len === 0) return;
        // Need len bytes for envelope.
        while (buf.byteLength < 4 + len) {
            const { value, done } = await reader.read();
            if (done) throw new Error('sealed-stream: truncated frame');
            buf = concat([buf, value]);
        }
        const env = decodeSealed(buf.subarray(4, 4 + len));
        buf = buf.slice(4 + len);
        const nonce = makeNonce(s2cPrefix, env.ctr);
        const pt = new Uint8Array(
            await crypto.subtle.decrypt(
                { name: 'AES-GCM', iv: nonce as BufferSource, additionalData: ad as BufferSource },
                aead,
                env.ct as BufferSource,
            ),
        );
        yield pt;
    }
}

