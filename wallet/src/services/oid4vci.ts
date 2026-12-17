// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Getting verifier credentials (F5, OpenID4VCI) from the attribute verifier:
 * a pool of SD-JWT VCs, one per new hardware holder key, issued from a source
 * check (the source proof) the verifier signed for this device.
 *
 * One request:
 *  1. a fresh c_nonce (POST /oid4vci/nonce);
 *  2. a holder key per credential (services/credential-keys), each with its
 *     key attestation: the Keystore chain on Android, privasys.id's statement
 *     over an App Attest assertion on iOS;
 *  3. a proof JWT per key (typ openid4vci-proof+jwt, aud the verifier, the
 *     c_nonce), and the device statement over the proofs' hashes signed by the
 *     main device key (the WIA's), with the WIA;
 *  4. the credentials back, each checked to be bound (cnf.jwk) to one of the
 *     keys just made, by thumbprint; position never binds, and one mismatch
 *     refuses the whole answer. Then they are kept (services/credential-store).
 *
 * What may be signed in the Face ID this asks for is limited in code, not by
 * convention (PoolSigner): a proof JWT of the fixed form, with the verifier as
 * audience, once per key made for this request; and the one device statement
 * over exactly those proofs. Nothing with an app's audience, nothing else.
 */

import { sha256 } from '@/services/crypto';
import { derToRawEcdsa } from '@/services/encauth';
import { base64urlToBytes, bytesToBase64url } from '@/utils/encoding';

import { AttributeVerifierError, canonicalJson, postToAttributeVerifier } from './attribute-verifier';
import {
    deleteHolderKey,
    endHolderKeyWindow,
    makeHolderKey,
    signWithHolderKey,
    thumbprintOf,
    asHolderJwk,
    type HolderAlg,
    type HolderJwk,
    type HolderKey,
    type P256Jwk,
} from './credential-keys';
import { putCredential, removeCredential, type CredentialEntry } from './credential-store';
import { iosKeyAttestation } from './key-attestation';
import { ensureWia, signForVerifier, verifierDevicePublicKey } from './wia';

/** How many credentials one request asks for, at most (the pool per source check). */
export const POOL_SIZE = 3;
const PROOF_TYP = 'openid4vci-proof+jwt';
const CONFIGURATION_ID = 'verified-attributes';

const utf8 = (s: string) => new TextEncoder().encode(s);
const b64json = (v: unknown) => bytesToBase64url(utf8(JSON.stringify(v)));

/** The device statement the main device key signs: exactly these keys, in this order, no whitespace. */
export function credentialStatement(proofJwts: readonly string[], sourceJti: string): string {
    const proofs = proofJwts.map((j) => bytesToBase64url(sha256(utf8(j))));
    return JSON.stringify({ op: 'credential', proofs, source: sourceJti });
}

/** The signing input of a proof JWT: header {alg, typ, jwk}, payload {aud, iat, nonce}. */
export function proofSigningInput(jwk: HolderJwk, audience: string, cNonce: string, iat: number, alg: HolderAlg = 'ES256'): string {
    if ((alg === 'ML-DSA-65') !== (jwk.kty === 'AKP')) throw new Error('the algorithm is not the key\'s');
    return `${b64json({ alg, typ: PROOF_TYP, jwk })}.${b64json({ aud: audience, iat, nonce: cNonce })}`;
}

/**
 * What the Face ID of one credential request may sign, and nothing else: a
 * proof JWT for each key made for this request, once, with the verifier as
 * audience; then the one device statement over exactly the proofs signed.
 */
export class PoolSigner {
    private readonly unsigned: Set<string>;
    private readonly proofs: string[] = [];
    private statementSigned = false;

    constructor(
        private readonly audience: string,
        private readonly cNonce: string,
        keys: readonly HolderKey[],
    ) {
        if (keys.length < 1 || keys.length > POOL_SIZE) throw new Error('a pool holds 1 to 3 keys');
        this.unsigned = new Set(keys.map((k) => k.id));
    }

    /** A proof JWT for one of this request's keys, once. */
    async proof(key: HolderKey, iat: number): Promise<string> {
        if (!this.unsigned.delete(key.id)) throw new Error('this key is not one to sign a proof with now');
        if (thumbprintOf(key.jwk) !== key.thumbprint) throw new Error('the key is not the one it claims');
        const input = proofSigningInput(key.jwk, this.audience, this.cNonce, iat, key.alg);
        const sig = await signWithHolderKey(key.id, utf8(input));
        const jwt = `${input}.${bytesToBase64url(sig)}`;
        this.proofs.push(jwt);
        return jwt;
    }

    /** The device statement over exactly the proofs signed, once, by the main device key: raw r||s. */
    async statement(sourceJti: string): Promise<{ statement: string; sig: string }> {
        if (this.statementSigned || this.proofs.length === 0 || this.unsigned.size > 0) {
            throw new Error('the device statement is signed once, over every proof of this request');
        }
        this.statementSigned = true;
        const statement = credentialStatement(this.proofs, sourceJti);
        const der = await signForVerifier(bytesToBase64url(utf8(statement)));
        const raw = derToRawEcdsa(base64urlToBytes(der));
        if (raw.length !== 64) throw new Error('the device signature must be 64 bytes');
        return { statement, sig: bytesToBase64url(raw) };
    }
}

/** A source proof (general JSON serialization): its jti, read from its disclosures. */
export function sourceJtiOf(sourceProof: unknown): string {
    const p = sourceProof as { signatures?: Array<{ header?: { disclosures?: unknown } }>; disclosures?: unknown } | null;
    const lists = [p?.signatures?.[0]?.header?.disclosures, p?.disclosures];
    for (const list of lists) {
        if (!Array.isArray(list)) continue;
        for (const d of list) {
            if (typeof d !== 'string') continue;
            try {
                const v = JSON.parse(new TextDecoder().decode(base64urlToBytes(d)));
                if (Array.isArray(v) && v.length === 3 && v[1] === 'jti' && typeof v[2] === 'string' && v[2] !== '') return v[2];
            } catch {
                /* not a disclosure */
            }
        }
    }
    throw new Error('the source proof discloses no jti');
}

/**
 * A credential as the verifier issues it: an SD-JWT VC in general JSON
 * serialization ({payload, signatures: [ES256, ML-DSA-65]}), which a compact
 * string cannot carry. Its issuer-signed payload, read.
 */
export function credentialPayload(credential: unknown): { cnf?: { jwk?: HolderJwk }; exp?: number } {
    const c = credential as { payload?: unknown; signatures?: unknown } | null;
    if (!c || typeof c.payload !== 'string' || !Array.isArray(c.signatures) || c.signatures.length === 0) {
        throw new Error('not an SD-JWT VC in general JSON serialization');
    }
    return JSON.parse(new TextDecoder().decode(base64urlToBytes(c.payload)));
}

/** Why a credential request ended, as the card says it. */
export type IssuanceRefusal =
    /** The source check must be done again (an older source proof). */
    | 'reverify'
    /** The verifier refused for now: another device, the day's cap, or the document. */
    | 'denied'
    /** Too many requests: try later. */
    | 'later'
    /** The verifier is not ready, or could not be reached. */
    | 'unavailable'
    /** The answer was not what was asked: nothing was kept. */
    | 'mismatch'
    | 'failed';

export class IssuanceRefused extends Error {
    constructor(
        readonly reason: IssuanceRefusal,
        message: string,
    ) {
        super(message);
        this.name = 'IssuanceRefused';
    }
}

function refusalOf(e: unknown): IssuanceRefused {
    if (e instanceof IssuanceRefused) return e;
    if (e instanceof AttributeVerifierError) {
        const code = String((e.body as { error?: unknown } | undefined)?.error ?? e.message);
        if (e.status === 409) return new IssuanceRefused('reverify', code);
        if (e.status === 403) return new IssuanceRefused('denied', code);
        if (e.status === 429) return new IssuanceRefused('later', code);
        if (e.status === 503 || e.status === 0) return new IssuanceRefused('unavailable', code);
    }
    return new IssuanceRefused('failed', e instanceof Error ? e.message : String(e));
}

const isInvalidNonce = (e: unknown) =>
    e instanceof AttributeVerifierError && e.status === 400 && (e.body as { error?: unknown } | undefined)?.error === 'invalid_nonce';

/**
 * Ask the attribute verifier for credentials from a source proof, and keep
 * them. Returns the entries kept. On any refusal every key made is deleted;
 * an invalid_nonce is answered once with a new nonce and new keys.
 */
export async function requestCredentials(opts: {
    /** The verifier's audience for proofs: its origin. */
    audience: string;
    /** The source check's proof (general JSON serialization). */
    sourceProof: unknown;
    /** How many credentials, 1 to POOL_SIZE. */
    count?: number;
    nowSeconds?: () => number;
    /**
     * Run once the verifier has answered the nonce, before any key is made:
     * nothing is done on this phone for a verifier that does not issue.
     */
    afterNonce?: () => Promise<void>;
}): Promise<CredentialEntry[]> {
    const now = opts.nowSeconds ?? (() => Math.floor(Date.now() / 1000));
    const count = Math.min(Math.max(opts.count ?? POOL_SIZE, 1), POOL_SIZE);
    const sourceJti = sourceJtiOf(opts.sourceProof);
    // A pool fill never opens the holder keys' window for anything else: it
    // asks for no holder step-up (authenticateForSigning with forHolderKeys),
    // and the window its first signature opens is closed when it ends.
    try {
        return await fill(opts, now, count, sourceJti);
    } finally {
        await endHolderKeyWindow();
    }
}

async function fill(
    opts: { audience: string; sourceProof: unknown; afterNonce?: () => Promise<void> },
    now: () => number,
    count: number,
    sourceJti: string,
): Promise<CredentialEntry[]> {
    for (let attempt = 0; attempt < 2; attempt++) {
        const keys: HolderKey[] = [];
        try {
            const { c_nonce: cNonce } = await postToAttributeVerifier<{ c_nonce: string }>('/oid4vci/nonce', {});
            if (typeof cNonce !== 'string' || cNonce === '') throw new IssuanceRefused('failed', 'no c_nonce');
            if (attempt === 0) await opts.afterNonce?.();
            for (let i = 0; i < count; i++) keys.push(await makeHolderKey(cNonce));
            const attestations: unknown[] = [];
            for (const k of keys) attestations.push(k.chain ?? (await iosKeyAttestation(k.thumbprint, cNonce)));
            const signer = new PoolSigner(opts.audience, cNonce, keys);
            const proofs: string[] = [];
            for (const k of keys) proofs.push(await signer.proof(k, now()));
            const device = await signer.statement(sourceJti);
            const wia = await ensureWia();
            if (!wia) throw new IssuanceRefused('failed', 'no wallet attestation');
            const answer = await postToAttributeVerifier<{ credentials?: Array<{ credential?: unknown }> }>('/oid4vci/credential', {
                credential_configuration_id: CONFIGURATION_ID,
                proofs: { jwt: proofs },
                key_attestations: attestations,
                source_proof: opts.sourceProof,
                device: { pub: await verifierDevicePublicKey(), sig: device.sig },
                wia,
            });
            return await keep(answer, keys, sourceJti, now());
        } catch (e) {
            for (const k of keys) await deleteHolderKey(k.id);
            if (attempt === 0 && isInvalidNonce(e)) continue;
            throw refusalOf(e);
        }
    }
    throw new IssuanceRefused('failed', 'the nonce was refused twice');
}

/**
 * Check every returned credential is bound to one of the keys just made, by
 * thumbprint, each key once, and keep them. Any mismatch refuses the whole
 * answer and keeps nothing.
 */
async function keep(
    answer: { credentials?: Array<{ credential?: unknown }> },
    keys: readonly HolderKey[],
    sourceJti: string,
    nowSeconds: number,
): Promise<CredentialEntry[]> {
    const list = answer?.credentials;
    if (!Array.isArray(list) || list.length === 0 || list.length > keys.length) {
        throw new IssuanceRefused('mismatch', 'the verifier answered with another number of credentials');
    }
    const byThumbprint = new Map(keys.map((k) => [k.thumbprint, k]));
    const matched: Array<{ key: HolderKey; credential: string; exp: number }> = [];
    for (const c of list) {
        if (!c?.credential || typeof c.credential !== 'object') throw new IssuanceRefused('mismatch', 'a credential is missing');
        let payload: ReturnType<typeof credentialPayload>;
        try {
            payload = credentialPayload(c.credential);
        } catch {
            throw new IssuanceRefused('mismatch', 'a credential does not read');
        }
        const jwk = asHolderJwk(payload.cnf?.jwk);
        const key = jwk ? byThumbprint.get(thumbprintOf(jwk)) : undefined;
        if (!key) throw new IssuanceRefused('mismatch', 'a credential is bound to a key this request did not make');
        byThumbprint.delete(key.thumbprint);
        if (!Number.isSafeInteger(payload.exp) || (payload.exp as number) <= nowSeconds) {
            throw new IssuanceRefused('mismatch', 'a credential has no future expiry');
        }
        // Kept as its RFC 8785 form: the signed strings inside stay byte-exact.
        matched.push({ key, credential: canonicalJson(c.credential), exp: payload.exp as number });
    }
    const kept: CredentialEntry[] = [];
    try {
        for (const m of matched) {
            kept.push(
                await putCredential(
                    { appId: '', source: sourceJti, holderKey: m.key.id, thumbprint: m.key.thumbprint, exp: m.exp },
                    m.credential,
                    nowSeconds,
                ),
            );
        }
    } catch (e) {
        // All or nothing: a credential that could not be kept takes the others with it.
        for (const k of kept) await removeCredential(k.id);
        throw e;
    }
    // Keys the verifier issued nothing for are not kept.
    for (const k of byThumbprint.values()) await deleteHolderKey(k.id);
    return kept;
}
