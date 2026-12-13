// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Holder keys for verifier credentials (F5): one hardware P-256 key per
 * credential, named under a prefix nothing else uses, so they can be found
 * and removed as a set.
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

export interface HolderKey {
    /** The native key id: HOLDER_KEY_PREFIX + 32 hex characters. */
    id: string;
    jwk: P256Jwk;
    /** RFC 7638 thumbprint, base64url without padding. */
    thumbprint: string;
    /** Android: the Keystore attestation chain, leaf first, standard base64 DER. */
    chain?: string[];
}

const isAndroid = () => Platform.OS === 'android';

/** Whether an id names a holder key. */
export const isHolderKeyId = (id: string): boolean => /^privasys\.cred-holder\.[0-9a-f]{32}$/.test(id);

/** The JWK of an uncompressed SEC1 P-256 point (base64url). */
export function jwkOf(publicKeyB64url: string): P256Jwk {
    const p = base64urlToBytes(publicKeyB64url);
    if (p.length !== 65 || p[0] !== 0x04) throw new Error('not an uncompressed P-256 point');
    return { crv: 'P-256', kty: 'EC', x: bytesToBase64url(p.slice(1, 33)), y: bytesToBase64url(p.slice(33)) };
}

/** RFC 7638 thumbprint of a P-256 JWK: SHA-256 of {"crv","kty","x","y"} with no whitespace, base64url. */
export function thumbprintOf(jwk: P256Jwk): string {
    const canonical = `{"crv":"${jwk.crv}","kty":"${jwk.kty}","x":"${jwk.x}","y":"${jwk.y}"}`;
    return bytesToBase64url(sha256(new TextEncoder().encode(canonical)));
}

function newKeyId(): string {
    const b = new Uint8Array(16);
    crypto.getRandomValues(b);
    return HOLDER_KEY_PREFIX + Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
}

/**
 * Make a new holder key for a credential request. On Android its attestation
 * certificate carries SHA-256 of `cNonce`, as the verifier checks.
 */
export async function makeHolderKey(cNonce: string): Promise<HolderKey> {
    const id = newKeyId();
    if (isAndroid()) {
        const challenge = bytesToBase64url(sha256(new TextEncoder().encode(cNonce)));
        const info = await NativeKeys.generateAttestedKey(id, challenge, HOLDER_KEY_AUTH_SECONDS);
        const jwk = jwkOf(info.publicKey);
        return { id, jwk, thumbprint: thumbprintOf(jwk), chain: info.chain };
    }
    const info = await NativeKeys.generateKey(id, true);
    const jwk = jwkOf(info.publicKey);
    return { id, jwk, thumbprint: thumbprintOf(jwk) };
}

/** Sign bytes with a holder key: ECDSA P-256 over SHA-256 (the hardware hashes), as raw r||s, 64 bytes. */
export async function signWithHolderKey(id: string, data: Uint8Array): Promise<Uint8Array> {
    if (!isHolderKeyId(id)) throw new Error('not a holder key');
    const b64 = bytesToBase64url(data);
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
    await NativeKeys.deleteKey(id, isAndroid() ? 'attested' : 'signing').catch(() => undefined);
}
