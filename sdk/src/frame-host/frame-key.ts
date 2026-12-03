// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

/**
 * The key of this browser's sign-in frame, and the proofs it makes (DPoP,
 * RFC 9449). The identity provider records the key with the sign-in, and
 * hands an approval for use only to a frame that proves it.
 *
 * The key is in IndexedDB, not extractable, in the same per-site partition as
 * the session, so every privasys.id document of a site in this browser has
 * the same one. Where the browser does not keep it, the key lives in the
 * memory of this document.
 */

import { base64UrlEncode } from '../sealed-encoding';

const DB_NAME = 'privasys_frame_key';
const STORE = 'keys';
const KEY_ID = 'frame';
/** How long IndexedDB may take before the key stays in memory. */
const DB_TIMEOUT_MS = 5_000;

export interface FrameKey {
    pair: CryptoKeyPair;
    /** Whether the other documents of this site, and the next ones, have it. */
    kept: boolean;
}

const request = <T>(r: IDBRequest<T>): Promise<T> => new Promise((resolve, reject) => {
    r.onsuccess = () => resolve(r.result);
    r.onerror = () => reject(r.error);
});

/** Store the pair unless there is one already, and return the stored one. */
async function keepPair(pair: CryptoKeyPair): Promise<CryptoKeyPair> {
    const open = indexedDB.open(DB_NAME, 1);
    open.onupgradeneeded = () => open.result.createObjectStore(STORE);
    const db = await request(open);
    try {
        // One transaction, so two documents that start together agree.
        const tx = db.transaction(STORE, 'readwrite');
        const done = new Promise<void>((resolve, reject) => {
            tx.oncomplete = () => resolve();
            tx.onabort = () => reject(tx.error);
        });
        done.catch(() => undefined); // awaited below, unless something fails first
        const store = tx.objectStore(STORE);
        const stored = await request(store.get(KEY_ID)) as CryptoKeyPair | undefined;
        if (!stored) store.put(pair, KEY_ID);
        await done;
        return stored ?? pair;
    } finally {
        db.close();
    }
}

/** The kept key, or else `pair` (a new one by default), which is then kept if
 *  the browser can. */
async function loadFrameKey(pair?: CryptoKeyPair): Promise<FrameKey> {
    pair ??= (await crypto.subtle.generateKey(
        { name: 'ECDSA', namedCurve: 'P-256' },
        false,
        ['sign'],
    )) as CryptoKeyPair;
    let timer: ReturnType<typeof setTimeout> | undefined;
    try {
        const timeout = new Promise<never>((_, reject) => {
            timer = setTimeout(() => reject(new Error('IndexedDB does not answer')), DB_TIMEOUT_MS);
        });
        return { pair: await Promise.race([keepPair(pair), timeout]), kept: true };
    } catch (err) {
        console.warn('[frame-host] this browser does not keep the frame key:', err);
        return { pair, kept: false };
    } finally {
        clearTimeout(timer);
    }
}

let frameKeyOnce: Promise<FrameKey> | undefined;

/** This document's frame key, made at its first use. */
export function frameKey(): Promise<FrameKey> {
    return (frameKeyOnce ??= loadFrameKey());
}

/** What a proof is bound to beside the request: an access token, an SDK key. */
export interface ProofFor {
    accessToken?: string;
    sdkPub?: Uint8Array;
}

const utf8 = (s: string) => new TextEncoder().encode(s);
const part = (o: unknown) => base64UrlEncode(utf8(JSON.stringify(o)));
const hash = async (b: Uint8Array) => base64UrlEncode(new Uint8Array(await crypto.subtle.digest('SHA-256', b as BufferSource)));

async function makeProof(key: FrameKey, method: string, url: string, bound: ProofFor, nonce: string | undefined): Promise<string> {
    const { x, y } = await crypto.subtle.exportKey('jwk', key.pair.publicKey);
    const u = new URL(url);
    const input = `${part({ typ: 'dpop+jwt', alg: 'ES256', jwk: { kty: 'EC', crv: 'P-256', x, y } })}.${part({
        htm: method,
        htu: u.origin + u.pathname,
        jti: base64UrlEncode(crypto.getRandomValues(new Uint8Array(16))),
        iat: Math.floor(Date.now() / 1000),
        ...(nonce ? { nonce } : {}),
        ...(bound.accessToken ? { ath: await hash(utf8(bound.accessToken)) } : {}),
        ...(bound.sdkPub ? { spk: await hash(bound.sdkPub) } : {}),
    })}`;
    const sig = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key.pair.privateKey, utf8(input));
    return `${input}.${base64UrlEncode(new Uint8Array(sig))}`;
}

/** The identity provider's latest nonce: its time, so this browser's clock
 *  does not matter. */
let nonce: string | undefined;

/**
 * POST to the identity provider with a proof by the frame's key. An answer
 * that asks for a current nonce has spent nothing: the request is sent again
 * with it, once.
 */
export async function postWithProof(
    url: string,
    init: { headers: Record<string, string>; body: string | URLSearchParams },
    bound: ProofFor = {},
): Promise<Response> {
    const key = await frameKey();
    const send = async (): Promise<Response> => {
        const resp = await fetch(url, {
            method: 'POST',
            cache: 'no-store',
            body: init.body,
            headers: { ...init.headers, DPoP: await makeProof(key, 'POST', url, bound, nonce) },
        });
        nonce = resp.headers.get('DPoP-Nonce') ?? nonce;
        return resp;
    };
    const resp = await send();
    if ((resp.status !== 400 && resp.status !== 401) || !resp.headers.get('DPoP-Nonce')) return resp;
    const body = await resp.clone().json().catch(() => null) as { error?: string } | null;
    return body?.error === 'use_dpop_nonce' ? send() : resp;
}

/** The sessions that have this document's key from its memory. */
const provenFromMemory = new Set<string>();

/**
 * POST to the token endpoint, with a proof when it can be repeated: a refresh
 * token given a key works with that key only. A key that is kept is always
 * proven. One in memory is proven for a session (`sessionId`) once an
 * approval needs it (`addKey`), by the document that then renews the session;
 * the document of a sign-in is gone before that.
 *
 * A refusal for the frame's key has spent nothing. IndexedDB can fail once
 * and work the next time, so without a kept key it is read again, and with it
 * the request is sent again, once.
 */
export async function postToken(
    url: string,
    form: Record<string, string>,
    opts: { sessionId?: string; addKey?: boolean } = {},
): Promise<Response> {
    const init = {
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams(form),
    };
    if (opts.sessionId && opts.addKey) provenFromMemory.add(opts.sessionId);
    const key = await frameKey();
    const prove = key.kept || (!!opts.sessionId && provenFromMemory.has(opts.sessionId));
    const resp = await (prove ? postWithProof(url, init) : fetch(url, { method: 'POST', ...init }));
    if (key.kept || resp.status !== 400) return resp;
    const body = await resp.clone().json().catch(() => null);
    if (!isFrameKeyRefusal(body)) return resp;
    frameKeyOnce = loadFrameKey(key.pair);
    return (await frameKey()).kept ? postWithProof(url, init) : resp;
}

/** Whether the token endpoint refused a refresh for the frame's key alone. */
export function isFrameKeyRefusal(body: unknown): boolean {
    return (body as { reason?: unknown } | null)?.reason === 'frame_key';
}
