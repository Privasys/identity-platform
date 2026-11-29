// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * The holder's root key, derived from the recovery phrase alone.
 *
 *   entropy = the 32 bytes a 24-word BIP-39 phrase encodes (checksum verified)
 *   seed    = HKDF-SHA256(ikm = entropy, salt = empty, info = "privasys-holder-root/v1", 32 bytes)
 *   root    = the Ed25519 key pair of that seed
 *
 * The info label is this key's own, so it can never coincide with the backup
 * key or anything else derived from the same entropy. Nothing here touches
 * the wallet's seed: the phone holds no authority over the record unless the
 * holder types the phrase. Neither the phrase nor this key is ever stored; the
 * caller clears the secret key once it has signed.
 */

import { ed25519 } from '@noble/curves/ed25519.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';

import { mnemonicToEntropy, normaliseMnemonic } from '@/services/bip39';

import { utf8 } from './ids';

export const HOLDER_ROOT_INFO = 'privasys-holder-root/v1';

export interface HolderRootKey {
    /** The 32-byte Ed25519 seed. The caller clears it after use. */
    secretKey: Uint8Array;
    /** The 32-byte Ed25519 public key. */
    publicKey: Uint8Array;
}

/** The root key of a phrase's 32 bytes of entropy. */
export function holderRootFromEntropy(entropy: Uint8Array): HolderRootKey {
    if (entropy.length !== 32) throw new Error('holder root: the phrase entropy is 32 bytes');
    const secretKey = hkdf(sha256, entropy, undefined, utf8(HOLDER_ROOT_INFO), 32);
    return { secretKey, publicKey: ed25519.getPublicKey(secretKey) };
}

/**
 * The root key of a typed recovery phrase. Formatting the phrase normaliser
 * forgives (case, spacing) gives the same key; a phrase that does not decode
 * with a valid checksum is refused.
 */
export function deriveHolderRoot(phrase: string | string[]): HolderRootKey {
    const words =
        typeof phrase === 'string'
            ? normaliseMnemonic(phrase)
            : normaliseMnemonic(phrase.join(' '));
    const entropy = mnemonicToEntropy(words);
    if (!entropy) throw new Error('holder root: the recovery phrase is not a valid 24-word phrase');
    try {
        return holderRootFromEntropy(entropy);
    } finally {
        entropy.fill(0);
    }
}
