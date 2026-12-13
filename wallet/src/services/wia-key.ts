// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * The wallet's verifier-facing device key: the key a WIA's cnf names, which
 * signs every request that carries the WIA.
 *
 * It is its own key, apart from the DID key ('privasys-wallet-default'), which
 * stays on the phone for DID uses (and to co-sign the rebind of identity
 * records made before holder commitments). One per privasys.id identity, as
 * privasys.id records the attested key per identity.
 *
 *  - Android: an attested Keystore key (NativeKeys generateAttestedKey) whose
 *    certificate carries the /wia/challenge it was made for. privasys.id checks
 *    its chain from Google's roots, and keeps it: the same key and chain serve
 *    later enrolments, until privasys.id refuses them and a new key is made.
 *  - iOS: a Secure Enclave key, proven by App Attest at each enrolment.
 *
 * Its user presence: 30 s after a strong biometric or the passcode (Android),
 * or the biometric the wallet's keys already use (iOS).
 */

import { Platform } from 'react-native';

import { sha256 } from '@/services/crypto';
import { bytesToHex } from '@/utils/encoding';

import * as NativeKeys from '../../modules/native-keys/src/index';
import { signWithDeviceKey } from './did';

/** How long an Android WIA key stays unlocked after the holder authenticates. */
export const WIA_KEY_AUTH_SECONDS = 30;

/** The WIA key's id for a privasys.id identity: never the DID key's. */
export function wiaKeyId(userId: string): string {
    if (!userId) throw new Error('no privasys.id identity for the WIA key');
    return `privasys-wia.${bytesToHex(sha256(new TextEncoder().encode(userId))).slice(0, 32)}`;
}

/** Whether this phone's WIA key is an attested Keystore key (Android) rather than a Secure Enclave key. */
export const wiaKeyIsAttested = (): boolean => Platform.OS === 'android';

/** Whether the WIA key exists on this phone. */
export async function wiaKeyExists(keyId: string): Promise<boolean> {
    return NativeKeys.keyExists(keyId, wiaKeyIsAttested() ? 'attested' : 'signing');
}

/** The WIA key's public key (base64url SEC1 uncompressed). Throws when it does not exist. */
export async function wiaPublicKey(keyId: string): Promise<NativeKeys.KeyInfo> {
    return NativeKeys.getPublicKey(keyId, wiaKeyIsAttested() ? 'attested' : 'signing');
}

/** Sign base64url bytes with the WIA key: ECDSA P-256 with SHA-256, DER, base64url. */
export async function signWithWiaKey(keyId: string, dataB64url: string): Promise<string> {
    if (wiaKeyIsAttested()) return (await NativeKeys.signAttested(keyId, dataB64url)).signature;
    return signWithDeviceKey(dataB64url, keyId);
}

/**
 * Make the WIA key. Android: a new attested key for this challenge (one
 * already there is replaced), returned with its chain. iOS: the Secure
 * Enclave key, kept if it exists.
 */
export async function makeWiaKey(keyId: string, challengeB64url: string): Promise<NativeKeys.KeyInfo & { chain?: string[] }> {
    if (wiaKeyIsAttested()) return NativeKeys.generateAttestedKey(keyId, challengeB64url, WIA_KEY_AUTH_SECONDS);
    return NativeKeys.generateKey(keyId, true);
}
