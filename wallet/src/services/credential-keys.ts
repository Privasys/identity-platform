// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Holder keys for verifier credentials (F5): one hardware key per credential,
 * named under a prefix nothing else uses, so they can be found and removed as
 * a set. ML-DSA-65 where the phone's secure hardware has it (the Secure Enclave
 * on iOS 26 and later, the Keystore on Android 17 phones that support it), P-256
 * otherwise, and P-256 whenever the phone refuses an ML-DSA key: no phone has to
 * be updated to hold credentials. The key's type is in its id.
 *
 *  - Android: an attested Keystore key (NativeKeys generateAttestedKey) whose
 *    certificate carries SHA-256 of the verifier's c_nonce, usable for 30 s
 *    after a strong biometric or the device passcode. Its chain goes to the
 *    verifier as the key attestation.
 *  - iOS: a Secure Enclave key; its key attestation is a statement privasys.id
 *    signs over an App Attest assertion (services/key-attestation).
 *
 * The key's JWK and RFC 7638 thumbprint are computed here from the public key
 * the hardware returns; the thumbprint is how a returned credential is matched
 * to the key it is bound to.
 */

import { Platform } from 'react-native';

import { sha256 } from '@/services/crypto';
import { derToRawEcdsa } from '@/services/encauth';
import { base64urlToBytes, bytesToBase64url } from '@/utils/encoding';

import * as NativeKeys from '../../modules/native-keys/src/index';

/** The prefix of every holder key's id: used by nothing else. */
export const HOLDER_KEY_PREFIX = 'privasys.cred-holder.';
/** How long a holder key stays usable after the holder authenticates (Security's cap). */
export const HOLDER_KEY_AUTH_SECONDS = 30;

/** A P-256 public key as a JWK (RFC 7517), members as RFC 7638 orders them. */
export interface P256Jwk {
    crv: 'P-256';
    kty: 'EC';
    x: string;
    y: string;
}

/** An ML-DSA-65 public key as a JWK (RFC 9964, key type AKP). */
export interface MlDsaJwk {
    alg: 'ML-DSA-65';
    kty: 'AKP';
    pub: string;
}

export type HolderJwk = P256Jwk | MlDsaJwk;

/** The JWS algorithm of a holder key: fixed by its type, never negotiated. */
export type HolderAlg = 'ES256' | 'ML-DSA-65';

/** The id prefix of an ML-DSA-65 holder key, after the holder prefix. */
const ML_DSA_MARK = 'mldsa65.';
const ML_DSA_65_PUBLIC_KEY_BYTES = 1952;
const ML_DSA_65_SIGNATURE_BYTES = 3309;

/**
 * Android makes ML-DSA holder keys only once a real Android 17 phone has
 * passed issuance with one (Security's condition); until then, P-256 there.
 */
export const ML_DSA_ON_ANDROID = false;

export interface HolderKey {
    /** The native key id: HOLDER_KEY_PREFIX + 32 hex characters. */
    id: string;
    alg: HolderAlg;
    jwk: HolderJwk;
    /** RFC 7638 thumbprint, base64url without padding. */
    thumbprint: string;
    /** Android: the Keystore attestation chain, leaf first, standard base64 DER. */
    chain?: string[];
}

const isAndroid = () => Platform.OS === 'android';

/** Whether an id names a holder key, P-256 or ML-DSA-65. */
export const isHolderKeyId = (id: string): boolean => /^privasys\.cred-holder\.(mldsa65\.)?[0-9a-f]{32}$/.test(id);

/** The algorithm a holder key signs with, from its id. */
export function holderKeyAlg(id: string): HolderAlg {
    if (!isHolderKeyId(id)) throw new Error('not a holder key');
    return id.startsWith(HOLDER_KEY_PREFIX + ML_DSA_MARK) ? 'ML-DSA-65' : 'ES256';
}

/** The JWK of a raw ML-DSA-65 public key (base64url). */
export function mlDsaJwkOf(publicKeyB64url: string): MlDsaJwk {
    const p = base64urlToBytes(publicKeyB64url);
    if (p.length !== ML_DSA_65_PUBLIC_KEY_BYTES) throw new Error('not an ML-DSA-65 public key');
    return { alg: 'ML-DSA-65', kty: 'AKP', pub: bytesToBase64url(p) };
}

/** The JWK of an uncompressed SEC1 P-256 point (base64url). */
export function jwkOf(publicKeyB64url: string): P256Jwk {
    const p = base64urlToBytes(publicKeyB64url);
    if (p.length !== 65 || p[0] !== 0x04) throw new Error('not an uncompressed P-256 point');
    return { crv: 'P-256', kty: 'EC', x: bytesToBase64url(p.slice(1, 33)), y: bytesToBase64url(p.slice(33)) };
}

/**
 * RFC 7638 thumbprint of a holder JWK, base64url: SHA-256 of its required
 * members in order with no whitespace. P-256: {"crv","kty","x","y"}; ML-DSA
 * (AKP, RFC 9964): {"alg","kty","pub"}.
 */
export function thumbprintOf(jwk: HolderJwk): string {
    const canonical =
        jwk.kty === 'AKP'
            ? `{"alg":"${jwk.alg}","kty":"${jwk.kty}","pub":"${jwk.pub}"}`
            : `{"crv":"${jwk.crv}","kty":"${jwk.kty}","x":"${jwk.x}","y":"${jwk.y}"}`;
    return bytesToBase64url(sha256(new TextEncoder().encode(canonical)));
}

/** A holder JWK of either type, or undefined for anything else. */
export function asHolderJwk(v: unknown): HolderJwk | undefined {
    const j = v as Record<string, unknown> | null;
    if (!j || typeof j !== 'object') return undefined;
    if (j.kty === 'EC' && j.crv === 'P-256' && typeof j.x === 'string' && typeof j.y === 'string') {
        return { crv: 'P-256', kty: 'EC', x: j.x, y: j.y };
    }
    if (j.kty === 'AKP' && j.alg === 'ML-DSA-65' && typeof j.pub === 'string') {
        return { alg: 'ML-DSA-65', kty: 'AKP', pub: j.pub };
    }
    return undefined;
}

function newKeyId(mark = ''): string {
    const b = new Uint8Array(16);
    crypto.getRandomValues(b);
    return HOLDER_KEY_PREFIX + mark + Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
}

/**
 * Make a new holder key for a credential request. On Android its attestation
 * certificate carries SHA-256 of `cNonce`, as the verifier checks.
 */
export async function makeHolderKey(cNonce: string): Promise<HolderKey> {
    const challenge = bytesToBase64url(sha256(new TextEncoder().encode(cNonce)));
    if ((!isAndroid() || ML_DSA_ON_ANDROID) && (await NativeKeys.mlDsaHolderKeysAvailable())) {
        const id = newKeyId(ML_DSA_MARK);
        try {
            const info = await NativeKeys.generateMlDsaHolderKey(id, challenge, HOLDER_KEY_AUTH_SECONDS);
            const jwk = mlDsaJwkOf(info.publicKey);
            console.log('[credential-keys] holder key made: ML-DSA-65');
            return { id, alg: 'ML-DSA-65', jwk, thumbprint: thumbprintOf(jwk), chain: info.chain };
        } catch (e) {
            // This phone refused an ML-DSA key: a P-256 one, as on any phone.
            await NativeKeys.deleteMlDsaHolderKey(id).catch(() => undefined);
            console.warn('[credential-keys] no ML-DSA holder key on this phone, P-256 instead:', e instanceof Error ? e.message : String(e));
        }
    }
    const id = newKeyId();
    if (isAndroid()) {
        const info = await NativeKeys.generateAttestedKey(id, challenge, HOLDER_KEY_AUTH_SECONDS);
        const jwk = jwkOf(info.publicKey);
        return { id, alg: 'ES256', jwk, thumbprint: thumbprintOf(jwk), chain: info.chain };
    }
    const info = await NativeKeys.generateKey(id, true);
    const jwk = jwkOf(info.publicKey);
    return { id, alg: 'ES256', jwk, thumbprint: thumbprintOf(jwk) };
}

/**
 * Sign bytes with a holder key, as its JWS algorithm wants the signature:
 * P-256, ECDSA over SHA-256 (the hardware hashes) as raw r||s, 64 bytes;
 * ML-DSA-65, FIPS 204 with an empty context, 3309 bytes.
 */
export async function signWithHolderKey(id: string, data: Uint8Array): Promise<Uint8Array> {
    const b64 = bytesToBase64url(data);
    if (holderKeyAlg(id) === 'ML-DSA-65') {
        const sig = base64urlToBytes((await NativeKeys.signMlDsaHolderKey(id, b64)).signature);
        if (sig.length !== ML_DSA_65_SIGNATURE_BYTES) throw new Error('an ML-DSA-65 signature must be 3309 bytes');
        return sig;
    }
    const der = isAndroid() ? (await NativeKeys.signAttested(id, b64)).signature : (await NativeKeys.sign(id, b64)).signature;
    const raw = derToRawEcdsa(base64urlToBytes(der));
    if (raw.length !== 64) throw new Error('a holder key signature must be 64 bytes');
    return raw;
}

/**
 * Close the holder keys' window (iOS): a pool fill's prompt never covers a
 * presentation, which always opens its own with the sign-in's Face ID.
 */
/** How many times closing the window failed this launch (logged, never shown). */
let windowCloseFailures = 0;

export async function endHolderKeyWindow(): Promise<void> {
    try {
        await NativeKeys.endHolderKeyWindow();
    } catch {
        // Behaviour stays: the window ends by its own 30 s clock. The count makes a failure visible.
        windowCloseFailures++;
        console.warn(`[credential-keys] the holder keys' window did not close (${windowCloseFailures} this launch)`);
    }
}

/** Delete a holder key. Never anything that is not one. */
export async function deleteHolderKey(id: string): Promise<void> {
    if (!isHolderKeyId(id)) return;
    if (holderKeyAlg(id) === 'ML-DSA-65') {
        await NativeKeys.deleteMlDsaHolderKey(id).catch(() => undefined);
        return;
    }
    await NativeKeys.deleteKey(id, isAndroid() ? 'attested' : 'signing').catch(() => undefined);
}
