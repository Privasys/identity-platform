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

import { freshBiometric } from './biometrics';
import { deleteHolderKey, holderKeyAlg, signWithHolderKey } from './credential-keys';
import { assignToApp, listCredentials, readCredential, removeCredential, type CredentialEntry } from './credential-store';

const QUERY_ID = 'verified-attributes';

export { readPresentationRequest, type PresentationRequest } from './presentation-request';
import type { PresentationRequest } from './presentation-request';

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

/**
 * A credential's claim against the value the holder chose.
 *
 * The verifier discloses each attribute as {value, method, source}, and
 * privasys.id takes only a "proven" one (an "observed" value is what a
 * provider's API said, unsigned): so the claim matches when it is proven and
 * its value is the chosen one. Strings are compared as the verifier compares
 * them (trimmed, case ignored), anything else as JSON.
 *
 * Case ignored on purpose: privasys.id gives the app the presented value, so
 * the app receives the spelling the verifier checked, which may differ in case
 * from the one on the sign-in card. That is expected, not a bug.
 */
export function sameClaimValue(claim: unknown, chosen: string): boolean {
    const c = claim as { value?: unknown; method?: unknown } | null;
    if (!c || typeof c !== 'object' || c.method !== 'proven' || c.value === undefined || c.value === null) return false;
    if (typeof c.value === 'string') return c.value.trim().toLowerCase() === chosen.trim().toLowerCase();
    try {
        return JSON.stringify(c.value) === JSON.stringify(JSON.parse(chosen));
    } catch {
        return false;
    }
}

/** A credential the wallet could present for this request: its entry, and the claims it can disclose. */
export interface Presentable {
    entry: CredentialEntry;
    /** Claims asked for that this credential discloses, with their values (for the card). */
    claims: Array<{ name: string; value: unknown }>;
    /**
     * A pooled credential presented to an app that already has a live one of
     * this wallet's (another key): that one's entry, whose key privasys.id
     * deregisters as this one registers ("replaces"). Only a live, bound
     * entry for this very app: privasys.id refuses any other thumbprint.
     */
    replaces?: CredentialEntry;
}

/**
 * The credential to present: one already given to this app, else one from the
 * pool; with a vct the request accepts, not expired, disclosing at least one
 * claim asked for. Null when there is none (the wallet then answers "none").
 *
 * With `chosen` (claim name to the value the holder chose to share on the
 * sign-in card), only claims named there count, and only where the
 * credential's value is that value: a credential issued for another of the
 * holder's addresses is never presented in place of the one chosen.
 */
export async function findPresentable(
    req: PresentationRequest,
    nowSeconds = Math.floor(Date.now() / 1000),
    chosen?: Readonly<Record<string, string>>,
): Promise<Presentable | null> {
    const all = await listCredentials();
    const entries = all.filter((e) => e.exp > nowSeconds + 60 && (e.appId === req.clientId || e.appId === ''));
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
            .filter((d): d is { name: string; value: unknown } => !!d && req.claims.includes(d.name))
            .filter((d) => !chosen || (Object.prototype.hasOwnProperty.call(chosen, d.name) && sameClaimValue(d.value, chosen[d.name])));
        if (claims.length === 0) continue;
        const live = entry.appId === '' ? all.find((e) => e.appId === req.clientId && e.bound && e.exp > nowSeconds && e.id !== entry.id) : undefined;
        return live ? { entry, claims, replaces: live } : { entry, claims };
    }
    return null;
}

const WINDOW = Symbol('holder-window');

/**
 * Proof that a sign-in's own Face ID opened the holder keys' window. Only
 * HolderWindow.open makes one (the constructor checks a module-private
 * symbol), and it asks for that Face ID: on iOS with forHolderKeys, so the
 * holder keys' 30 s context opens on it and the sign-in's passkey rides the
 * same prompt; on Android a strong biometric, which opens the holder keys'
 * own 30 s Keystore window. Nothing else in the app can claim one.
 */
export class HolderWindow {
    readonly openedBy = 'sign-in' as const;
    private constructor(
        readonly at: number,
        token: symbol,
    ) {
        if (token !== WINDOW) throw new Error('a holder window is opened only by its sign-in');
    }

    /** The sign-in's Face ID; null when the holder declines. */
    static async open(prompt: string, cancel: string): Promise<HolderWindow | null> {
        return (await freshBiometric(prompt, cancel, true)) ? new HolderWindow(Date.now(), WINDOW) : null;
    }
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
    if (!(window instanceof HolderWindow) || nowSeconds * 1000 - window.at > 30_000) {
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
    // The holder key's own algorithm, fixed by its type.
    const input = `${enc({ alg: holderKeyAlg(p.entry.holderKey), typ: 'kb+jwt' })}.${enc({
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
    const body =
        'none' in out
            ? { session_id: sessionId, none: true }
            : {
                  session_id: sessionId,
                  vp_token: out.vpToken,
                  ...(out.presented.replaces ? { replaces: out.presented.replaces.thumbprint } : {}),
              };
    const res = await fetch(`${IDP_BASE_URL}/session/presentation`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer wallet:${sessionToken}` },
        body: JSON.stringify(body),
    });
    if (!res.ok) throw new Error(`privasys.id refused the presentation (${res.status})`);
    if ('none' in out) return;
    await assignToApp(out.presented.entry.id, out.clientId);
    // The replaced credential's key is deregistered at privasys.id: gone here too.
    const old = out.presented.replaces;
    if (old) {
        await removeCredential(old.id);
        await deleteHolderKey(old.holderKey);
    }
}
