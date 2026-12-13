// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Presenting a verifier credential at a sign-in (F5, OpenID4VP through
 * privasys.id). privasys.id states the request (presentation_request: the app's
 * client_id, a nonce and a DCQL query naming the claims it asks for); the
 * wallet presents one credential with only the claims the holder chose among
 * those, bound to the sign-in by a KB-JWT its holder key signs.
 *
 * The presentation is the verifier's own credential object, both issuer
 * signatures unchanged, with only the chosen disclosures and the KB-JWT in its
 * first signature's unprotected header. It goes to privasys.id on the session
 * the sign-in's passkey just opened, which registers the holder key for that
 * app (the first KB-JWT is the proof of possession).
 *
 * A KB-JWT is signed only after the sign-in's own Face ID opened the holder
 * keys' window (authenticateForSigning with forHolderKeys on iOS); the caller
 * passes that proof in (HolderWindow), so nothing else can sign one.
 */

import { sha256 } from '@/services/crypto';
import { base64urlToBytes, bytesToBase64url } from '@/utils/encoding';

import { signWithHolderKey } from './credential-keys';
import { assignToApp, listCredentials, readCredential, type CredentialEntry } from './credential-store';

const QUERY_ID = 'verified-attributes';
const FORMAT = 'dc+sd-jwt';
const NONCE = /^[A-Za-z0-9_-]{43}$/;
const CLAIM = /^[a-z][a-z0-9_]{0,63}$/;

/** What privasys.id asks a sign-in to present. */
export interface PresentationRequest {
    clientId: string;
    nonce: string;
    /** The vct values the credential must have. */
    vct: string[];
    /** The claims the app asks for (top-level names). */
    claims: string[];
}

/** Read privasys.id's presentation_request; null when it is absent or not the one shape this wallet presents. */
export function readPresentationRequest(raw: unknown): PresentationRequest | null {
    const r = raw as { client_id?: unknown; nonce?: unknown; dcql_query?: { credentials?: unknown; credential_sets?: unknown } } | null;
    if (!r || typeof r.client_id !== 'string' || r.client_id === '' || typeof r.nonce !== 'string' || !NONCE.test(r.nonce)) return null;
    const creds = r.dcql_query?.credentials;
    if (!Array.isArray(creds) || creds.length !== 1 || r.dcql_query?.credential_sets !== undefined) return null;
    const q = creds[0] as { id?: unknown; format?: unknown; meta?: { vct_values?: unknown }; claims?: unknown };
    if (q.id !== QUERY_ID || q.format !== FORMAT) return null;
    const vct = q.meta?.vct_values;
    if (!Array.isArray(vct) || vct.length === 0 || vct.some((v) => typeof v !== 'string' || v === '')) return null;
    if (!Array.isArray(q.claims) || q.claims.length === 0) return null;
    const claims: string[] = [];
    for (const c of q.claims) {
        const path = (c as { path?: unknown })?.path;
        if (!Array.isArray(path) || path.length !== 1 || typeof path[0] !== 'string' || !CLAIM.test(path[0])) return null;
        if (!claims.includes(path[0])) claims.push(path[0]);
    }
    return { clientId: r.client_id, nonce: r.nonce, vct: vct as string[], claims };
}

/** A credential object as the verifier issued it. */
interface CredentialObject {
    payload: string;
    signatures: Array<{ protected: string; header?: { disclosures?: string[] }; signature: string }>;
}

function parseCredential(text: string): CredentialObject {
    const c = JSON.parse(text) as CredentialObject;
    if (typeof c?.payload !== 'string' || !Array.isArray(c.signatures) || c.signatures.length < 1) throw new Error('not a credential');
    for (const s of c.signatures) if (typeof s?.protected !== 'string' || typeof s?.signature !== 'string') throw new Error('not a credential');
    return c;
}

const decodeJson = (b64: string): unknown => JSON.parse(new TextDecoder().decode(base64urlToBytes(b64)));

/** A disclosure's claim name and value, or null when it is not a claim disclosure ([salt, name, value]). */
function disclosed(d: string): { name: string; value: unknown } | null {
    try {
        const v = decodeJson(d);
        return Array.isArray(v) && v.length === 3 && typeof v[1] === 'string' ? { name: v[1], value: v[2] } : null;
    } catch {
        return null;
    }
}

/** sd_hash (RFC 9901 §8.1, general serialization): SHA-256 of first signature's protected.payload.signature~, then each presented disclosure~. */
export function sdHash(c: CredentialObject, disclosures: readonly string[]): string {
    const s0 = c.signatures[0];
    const S = `${s0.protected}.${c.payload}.${s0.signature}~${disclosures.map((d) => `${d}~`).join('')}`;
    return bytesToBase64url(sha256(new TextEncoder().encode(S)));
}

/** A credential the wallet could present for this request: its entry, and the claims it can disclose. */
export interface Presentable {
    entry: CredentialEntry;
    /** Claims asked for that this credential discloses, with their values (for the card). */
    claims: Array<{ name: string; value: unknown }>;
}

/**
 * The credential to present: one already given to this app, else one from the
 * pool; with a vct the request accepts, not expired, disclosing at least one
 * claim asked for. Null when there is none (the wallet then answers "none").
 */
export async function findPresentable(req: PresentationRequest, nowSeconds = Math.floor(Date.now() / 1000)): Promise<Presentable | null> {
    const entries = (await listCredentials()).filter((e) => e.exp > nowSeconds + 60 && (e.appId === req.clientId || e.appId === ''));
    // The app's own first, then the pool, newest first.
    entries.sort((a, b) => Number(b.appId === req.clientId) - Number(a.appId === req.clientId) || b.storedAt - a.storedAt);
    for (const entry of entries) {
        const text = await readCredential(entry.id);
        if (!text) continue;
        let c: CredentialObject;
        try {
            c = parseCredential(text);
        } catch {
            continue;
        }
        const payload = decodeJson(c.payload) as { vct?: unknown };
        if (typeof payload?.vct !== 'string' || !req.vct.includes(payload.vct)) continue;
        const claims = (c.signatures[0].header?.disclosures ?? [])
            .map(disclosed)
            .filter((d): d is { name: string; value: unknown } => !!d && req.claims.includes(d.name));
        if (claims.length > 0) return { entry, claims };
    }
    return null;
}

/** Proof that the sign-in's own Face ID opened the holder keys' window, given by the sign-in flow only. */
export interface HolderWindow {
    readonly openedBy: 'sign-in';
    readonly at: number;
}

/**
 * The vp_token presenting `chosen` claims of a credential, with its KB-JWT.
 * Only claims the request asks for, at least one; the other disclosures, and
 * every unprotected header but the first signature's, are left out.
 */
export async function buildPresentation(
    req: PresentationRequest,
    p: Presentable,
    chosen: readonly string[],
    window: HolderWindow,
    nowSeconds = Math.floor(Date.now() / 1000),
): Promise<{ [QUERY_ID]: [CredentialObject] }> {
    if (window.openedBy !== 'sign-in' || nowSeconds * 1000 - window.at > 30_000) {
        throw new Error('a presentation is signed only within its sign-in\'s own Face ID');
    }
    const names = chosen.filter((n) => req.claims.includes(n));
    if (names.length === 0) throw new Error('a presentation discloses at least one claim asked for');
    const text = await readCredential(p.entry.id);
    if (!text) throw new Error('the credential is gone');
    const c = parseCredential(text);
    const disclosures = (c.signatures[0].header?.disclosures ?? []).filter((d) => {
        const x = disclosed(d);
        return !!x && names.includes(x.name);
    });
    if (disclosures.length === 0) throw new Error('the credential discloses none of the chosen claims');
    const enc = (v: unknown) => bytesToBase64url(new TextEncoder().encode(JSON.stringify(v)));
    const input = `${enc({ alg: 'ES256', typ: 'kb+jwt' })}.${enc({
        aud: req.clientId,
        nonce: req.nonce,
        iat: nowSeconds,
        sd_hash: sdHash(c, disclosures),
    })}`;
    const sig = await signWithHolderKey(p.entry.holderKey, new TextEncoder().encode(input));
    const kbJwt = `${input}.${bytesToBase64url(sig)}`;
    const [first, ...rest] = c.signatures;
    const presented: CredentialObject = {
        payload: c.payload,
        signatures: [
            { protected: first.protected, header: { disclosures, kb_jwt: kbJwt } as { disclosures: string[] }, signature: first.signature },
            ...rest.map((s) => ({ protected: s.protected, signature: s.signature })),
        ],
    };
    return { [QUERY_ID]: [presented] };
}

const IDP_BASE_URL = process.env['EXPO_PUBLIC_IDP_URL'] || 'https://privasys.id';

/**
 * Send the presentation (or "none") to privasys.id on the session the sign-in's
 * passkey just opened. One post per sign-in. On success the credential is
 * given to the app and marked bound.
 */
export async function postPresentation(
    sessionToken: string,
    sessionId: string,
    out: { vpToken: Awaited<ReturnType<typeof buildPresentation>>; presented: Presentable; clientId: string } | { none: true },
): Promise<void> {
    const body = 'none' in out ? { session_id: sessionId, none: true } : { session_id: sessionId, vp_token: out.vpToken };
    const res = await fetch(`${IDP_BASE_URL}/session/presentation`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer wallet:${sessionToken}` },
        body: JSON.stringify(body),
    });
    if (!res.ok) throw new Error(`privasys.id refused the presentation (${res.status})`);
    if (!('none' in out)) await assignToApp(out.presented.entry.id, out.clientId);
}
