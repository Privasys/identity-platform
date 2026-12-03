// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

/**
 * Wire version 2 of the sealed session: its encodings, keys and rules.
 *
 *  - A request seals its method, its full target (path and query) and every
 *    header the caller set, beside its body. The outer request is a POST to
 *    the path, with the transport headers only.
 *  - A response seals its status and headers. A stream's first frame is its
 *    head, and a sealed end frame precedes the zero-length terminator.
 *  - Each direction, and each WebSocket stream, has its own key, derived from
 *    the voucher the enclave accepted.
 *  - Every AAD names its kind, and a response and its frames name the
 *    request's counter, so an answer cannot be moved to another request.
 *
 * Mirrored by the enclave relay (sessionrelay/wirev2.go);
 * test/vectors/wirev2.json holds the vectors both reproduce.
 */

import {
    bytesEqual, cborByteString, cborHeader, cborTextString, cborUint, concat,
    decodeSealed, encodeSealed, readByteString, readTextString, readUint,
} from './sealed-encoding';

/** One `[name, value]` pair. */
export type SealedHeader = [name: string, value: string];

const MAX_HEADER_BYTES = 64 * 1024;
const MAX_HEADER_ENTRIES = 100;
/** The whole envelope of a WebSocket open: what the gateway accepts before
 *  the enclave has answered. */
export const MAX_WS_OPEN_BYTES = 4096;
const GCM_TAG_BYTES = 16;
const SESSION_ID_BYTES = 16;

const utf8 = (s: string): Uint8Array => new TextEncoder().encode(s);

// ── Keys ────────────────────────────────────────────────────────────

/** The keys of one v2 session. */
export class WireKeys {
    private constructor(
        private readonly ikm: CryptoKey,
        private readonly salt: Uint8Array,
        /** Seals requests. */
        readonly c2s: CryptoKey,
        /** Opens responses and their streams. */
        readonly s2c: CryptoKey,
    ) {}

    /** `ikm` is the ECDH secret as an HKDF key; `voucherPayload` the decoded
     *  payload of the voucher this session was bootstrapped with. */
    static async derive(ikm: CryptoKey, sessionId: Uint8Array, voucherPayload: Uint8Array): Promise<WireKeys> {
        if (sessionId.byteLength !== SESSION_ID_BYTES) throw new Error('sealed session: malformed session id');
        if (!voucherPayload.byteLength) throw new Error('sealed session: no voucher');
        const hash = new Uint8Array(await crypto.subtle.digest('SHA-256', voucherPayload as BufferSource));
        const salt = concat([sessionId, hash]);
        return new WireKeys(
            ikm, salt,
            await deriveAead(ikm, salt, 'privasys-session/v2/c2s'),
            await deriveAead(ikm, salt, 'privasys-session/v2/s2c'),
        );
    }

    /** The keys of one WebSocket stream. */
    async stream(streamHex: string): Promise<{ c2s: CryptoKey; s2c: CryptoKey }> {
        return {
            c2s: await deriveAead(this.ikm, this.salt, `privasys-session/v2/ws-c2s/${streamHex}`),
            s2c: await deriveAead(this.ikm, this.salt, `privasys-session/v2/ws-s2c/${streamHex}`),
        };
    }
}

function deriveAead(ikm: CryptoKey, salt: Uint8Array, info: string): Promise<CryptoKey> {
    return crypto.subtle.deriveKey(
        { name: 'HKDF', hash: 'SHA-256', salt: salt as BufferSource, info: utf8(info) as BufferSource },
        ikm,
        { name: 'AES-GCM', length: 256 },
        false,
        ['encrypt', 'decrypt'],
    );
}

// ── Envelope ────────────────────────────────────────────────────────

/** The counter alone: a key belongs to one direction of one session or stream. */
function nonceOf(ctr: bigint): Uint8Array {
    const nonce = new Uint8Array(12);
    new DataView(nonce.buffer).setBigUint64(4, ctr, false);
    return nonce;
}

export async function seal(key: CryptoKey, ctr: bigint, plaintext: Uint8Array, aad: string): Promise<Uint8Array> {
    const ct = await crypto.subtle.encrypt(
        { name: 'AES-GCM', iv: nonceOf(ctr) as BufferSource, additionalData: utf8(aad) as BufferSource },
        key,
        plaintext as BufferSource,
    );
    return encodeSealed({ v: 2, ctr, ct: new Uint8Array(ct) });
}

/** Decode a v2 envelope, refusing every encoding but the one `seal` writes. */
export function decodeEnvelope(bytes: Uint8Array): { ctr: bigint; ct: Uint8Array } {
    const env = decodeSealed(bytes);
    if (env.v !== 2) throw new Error(`sealed session: envelope version ${env.v}`);
    const head = encodeSealed({ v: 2, ctr: env.ctr, ct: new Uint8Array(0) });
    // The head ends with the length of `ct`: an empty one, one byte long.
    const canonical = concat([head.subarray(0, head.byteLength - 1), cborHeader(2, BigInt(env.ct.byteLength))]);
    if (!startsWith(bytes, canonical) || bytes.byteLength !== canonical.byteLength + env.ct.byteLength) {
        throw new Error('sealed session: the envelope is not canonical');
    }
    return env;
}

async function openDecoded(key: CryptoKey, env: { ctr: bigint; ct: Uint8Array }, aad: string): Promise<Uint8Array> {
    return new Uint8Array(await crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: nonceOf(env.ctr) as BufferSource, additionalData: utf8(aad) as BufferSource },
        key,
        env.ct as BufferSource,
    ));
}

export async function open(key: CryptoKey, bytes: Uint8Array, aad: string): Promise<{ ctr: bigint; plaintext: Uint8Array }> {
    const env = decodeEnvelope(bytes);
    return { ctr: env.ctr, plaintext: await openDecoded(key, env, aad) };
}

// ── AAD ─────────────────────────────────────────────────────────────

/** `path` is the path of the outer request as sent: no query. */
export const aad = {
    request: (path: string, sid: string): string => `privasys-sealed/v2:req:${path}:${sid}`,
    response: (path: string, sid: string, reqCtr: bigint): string => `privasys-sealed/v2:res:${path}:${sid}:${reqCtr}`,
    /** Stream frame `i`; frame 0 is the head. */
    frame: (path: string, sid: string, reqCtr: bigint, i: number): string => `privasys-sealed/v2:frame:${path}:${sid}:${reqCtr}:${i}`,
    /** The end of a stream of `frames` frames. */
    end: (path: string, sid: string, reqCtr: bigint, frames: number): string => `privasys-sealed/v2:end:${path}:${sid}:${reqCtr}:${frames}`,
    /** Every frame of a WebSocket, both ways. */
    ws: (path: string, sid: string, streamHex: string): string => `privasys-sealed/v2:ws:${path}:${sid}:${streamHex}`,
};

// ── Request ─────────────────────────────────────────────────────────

/**
 * The outer path and the sealed target of a caller's path. The path keeps
 * only the characters the gateway passes on unchanged; any other is
 * percent-encoded here, so that the outer path and the sealed one agree.
 */
export function targetOf(host: string, callerPath: string): { path: string; target: string } {
    if (!callerPath.startsWith('/')) throw new TypeError('the path must start with "/"');
    const url = new URL(`https://${host}${callerPath}`);
    const path = url.pathname.replace(
        /%[0-9A-Fa-f]{2}|[^A-Za-z0-9\-._~!$&'()*+,;=:@/[\]]/gu,
        (c) => (c.length === 3 && c[0] === '%' ? c : percentEncode(c)),
    );
    return { path, target: path + url.search };
}

function percentEncode(c: string): string {
    return Array.from(utf8(c), (b) => `%${b.toString(16).toUpperCase().padStart(2, '0')}`).join('');
}

/** What routing and framing own, and what a browser never lets a page set.
 *  The relay refuses them too, and the `x-privasys-*` names it keeps. */
const REFUSED_NAMES = new Set([
    'host', 'content-length', 'transfer-encoding', 'connection', 'keep-alive', 'te', 'trailer',
    'upgrade', 'expect', 'via', 'date', 'accept-encoding', 'cookie', 'origin', 'referer',
    'forwarded', 'x-real-ip',
]);
const REFUSED_PREFIXES = ['sec-', 'proxy-', 'access-control-request-', 'x-forwarded-'];

/** The caller's headers as they are sealed. Throws a TypeError for one that
 *  cannot be. With a body and no content type, the app is told it is JSON. */
export function requestHeaders(init: HeadersInit | undefined, hasBody: boolean): SealedHeader[] {
    const out: SealedHeader[] = [];
    // Headers lowercases the names and joins the values of a repeated one.
    new Headers(init).forEach((value, name) => {
        if (name.includes('_') || REFUSED_NAMES.has(name) || REFUSED_PREFIXES.some((p) => name.startsWith(p))
            || (name === 'authorization' && /^privasyssession(?:[ \t]|$)/i.test(value))) {
            throw new TypeError(`the header ${name} cannot be sent to the app`);
        }
        if (!/^[\t\x20-\x7e]*$/.test(value)) throw new TypeError(`the header ${name} has a character that is not ASCII`);
        out.push([name, value]);
    });
    if (hasBody && !out.some(([name]) => name === 'content-type')) out.push(['content-type', 'application/json']);
    if (out.length > MAX_HEADER_ENTRIES || encodeHeaders(out).byteLength > MAX_HEADER_BYTES) {
        throw new TypeError('the headers are too large to send to the app');
    }
    return out;
}

function encodeHeaders(headers: SealedHeader[]): Uint8Array {
    return concat([
        cborHeader(4, BigInt(headers.length)),
        ...headers.flatMap(([name, value]) => [new Uint8Array([0x82]), cborTextString(name), cborTextString(value)]),
    ]);
}

const key = (n: number): Uint8Array => new Uint8Array([n]);

/** The request an attempt replaces: the session it was sent on, and its counter. */
export interface Resend {
    sessionId: Uint8Array;
    ctr: bigint;
}

export function encodeRequest(method: string, target: string, headers: SealedHeader[], body: Uint8Array, resend?: Resend): Uint8Array {
    if (resend && resend.sessionId.byteLength !== SESSION_ID_BYTES) throw new Error('sealed session: malformed session id');
    return concat([
        new Uint8Array([resend ? 0xa5 : 0xa4]),
        key(1), cborTextString(method),
        key(2), cborTextString(target),
        key(3), encodeHeaders(headers),
        key(4), cborByteString(body),
        ...(resend ? [key(5), new Uint8Array([0x82]), cborByteString(resend.sessionId), cborUint(resend.ctr)] : []),
    ]);
}

/** The sealed header of an answer the relay gives in place of the app. It
 *  drops the app's own `x-privasys-*` headers, so no app can set it. */
export const REFUSED_HEADER = 'x-privasys-refused';

/** The plaintext of a WebSocket open. */
export function encodeSocketOpen(target: string, headers: SealedHeader[]): Uint8Array {
    return concat([new Uint8Array([0xa2]), key(2), cborTextString(target), key(3), encodeHeaders(headers)]);
}

// ── Response ────────────────────────────────────────────────────────

export interface SealedHead {
    status: number;
    headers: Headers;
}

/** Decode `{1: status, 2: headers}`, and with a body `3: body`. Only the
 *  canonical encoding is accepted: what was read is encoded again and must
 *  give the same bytes. */
function decodeResponse(bytes: Uint8Array, withBody: boolean): { status: number; headers: SealedHeader[]; body: Uint8Array } {
    const malformed = (): Error => new Error('sealed session: malformed answer');
    const map = withBody ? 0xa3 : 0xa2;
    if (bytes[0] !== map || bytes[1] !== 1) throw malformed();
    let off: number;
    let status: bigint;
    [status, off] = readUint(bytes, 2);
    if (bytes[off++] !== 2 || bytes[off] >> 5 !== 4) throw malformed();
    let count: bigint;
    // An array's header is an unsigned integer with another major type.
    [count, off] = readUint(bytes, off, 4);
    if (count > BigInt(bytes.byteLength)) throw malformed();
    const headers: SealedHeader[] = [];
    for (let i = 0n; i < count; i++) {
        if (bytes[off++] !== 0x82) throw malformed();
        let name: string;
        let value: string;
        [name, off] = readTextString(bytes, off);
        [value, off] = readTextString(bytes, off);
        headers.push([name, value]);
    }
    let body: Uint8Array = new Uint8Array(0);
    if (withBody) {
        if (bytes[off++] !== 3) throw malformed();
        [body] = readByteString(bytes, off);
    }
    const head = concat([
        key(map), key(1), cborUint(status), key(2), encodeHeaders(headers),
        ...(withBody ? [key(3), cborHeader(2, BigInt(body.byteLength))] : []),
    ]);
    if (!startsWith(bytes, head) || bytes.byteLength !== head.byteLength + body.byteLength) throw malformed();
    return { status: Number(status), headers, body };
}

/** A header value may be any text; `Headers` takes bytes only. Text beyond
 *  ASCII is given as its UTF-8 bytes, as `fetch` gives it. */
function headersOf(pairs: SealedHeader[]): Headers {
    const out = new Headers();
    for (const [name, value] of pairs) {
        out.append(name, /^[\x00-\x7f]*$/.test(value) ? value : String.fromCharCode(...utf8(value)));
    }
    return out;
}

/** Open the single answer to request `reqCtr`. */
export async function openResponse(
    s2c: CryptoKey, bytes: Uint8Array, path: string, sid: string, reqCtr: bigint,
): Promise<SealedHead & { body: Uint8Array }> {
    const { plaintext } = await open(s2c, bytes, aad.response(path, sid, reqCtr));
    const r = decodeResponse(plaintext, true);
    return { status: r.status, headers: headersOf(r.headers), body: r.body };
}

/**
 * Open the streamed answer to request `reqCtr`. Resolves with its head once
 * that has arrived; `chunks` then yields each body chunk as it comes, and
 * throws when a frame is missing, out of place or not followed by the end.
 */
export async function openStream(
    s2c: CryptoKey, reader: ReadableStreamDefaultReader<Uint8Array>, path: string, sid: string, reqCtr: bigint,
): Promise<SealedHead & { chunks: AsyncGenerator<Uint8Array> }> {
    const frames = new FrameReader(reader);
    const first = await frames.next();
    if (!first) throw new Error('sealed stream: no head');
    const head = decodeResponse((await open(s2c, first, aad.frame(path, sid, reqCtr, 0))).plaintext, false);

    async function* chunks(): AsyncGenerator<Uint8Array> {
        for (let i = 1; ; i++) {
            const frame = await frames.next();
            if (!frame) throw new Error('sealed stream: cut short');
            const env = decodeEnvelope(frame);
            // Only the end has an empty plaintext: the relay writes no empty chunk.
            if (env.ct.byteLength === GCM_TAG_BYTES) {
                await openDecoded(s2c, env, aad.end(path, sid, reqCtr, i));
                if (await frames.next()) throw new Error('sealed stream: a frame after the end');
                return;
            }
            yield await openDecoded(s2c, env, aad.frame(path, sid, reqCtr, i));
        }
    }
    return { status: head.status, headers: headersOf(head.headers), chunks: chunks() };
}

/** Splits a response body into its length-prefixed frames. */
class FrameReader {
    private buf: Uint8Array = new Uint8Array(0);

    constructor(private readonly reader: ReadableStreamDefaultReader<Uint8Array>) {}

    /** The next frame, or null at the zero-length terminator. */
    async next(): Promise<Uint8Array | null> {
        await this.fill(4);
        const len = new DataView(this.buf.buffer, this.buf.byteOffset, 4).getUint32(0, false);
        await this.fill(4 + len);
        const frame = this.buf.subarray(4, 4 + len);
        this.buf = this.buf.subarray(4 + len);
        return len === 0 ? null : frame;
    }

    private async fill(n: number): Promise<void> {
        if (this.buf.byteLength >= n) return;
        const parts = [this.buf];
        let have = this.buf.byteLength;
        while (have < n) {
            const { value, done } = await this.reader.read();
            if (done) throw new Error('sealed stream: cut short');
            parts.push(value);
            have += value.byteLength;
        }
        this.buf = concat(parts);
    }
}

function startsWith(bytes: Uint8Array, prefix: Uint8Array): boolean {
    return bytes.byteLength >= prefix.byteLength && bytesEqual(bytes.subarray(0, prefix.byteLength), prefix);
}
