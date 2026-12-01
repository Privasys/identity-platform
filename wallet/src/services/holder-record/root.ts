// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * The holder's root key, derived from the wallet's data root.
 *
 *   seed = HKDF-SHA256(ikm = data root, salt = empty, info = "privasys-holder-root/v2", 32 bytes)
 *   root = the Ed25519 key pair of that seed
 *
 * Every phone of the holder holds the data root, and the encrypted backup
 * carries it, wrapped under the recovery phrase. So every phone derives the
 * same root, a recovery gets it back from the backup, and changing the phrase
 * (which only re-wraps the backup) leaves it as it is: vaults never hear of a
 * phrase change (plan §5 item 1, Bertrand 2026-12-01). The info label is this
 * key's own, so it never coincides with anything else derived from the data
 * root. The caller asks for the phone's unlock before using it, and clears the
 * secret key once it has signed.
 *
 * v1 derived the root from the recovery phrase; no vault ever held a v1 root.
 */

import { ed25519 } from '@noble/curves/ed25519.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';

import { utf8 } from './ids';

export const HOLDER_ROOT_INFO = 'privasys-holder-root/v2';

export interface HolderRootKey {
    /** The 32-byte Ed25519 seed. The caller clears it after use. */
    secretKey: Uint8Array;
    /** The 32-byte Ed25519 public key. */
    publicKey: Uint8Array;
}

/** The root key of a wallet's data root. */
export function holderRootFromDataRoot(dataRoot: Uint8Array): HolderRootKey {
    if (dataRoot.length !== 32) throw new Error('holder root: the data root is 32 bytes');
    const secretKey = hkdf(sha256, dataRoot, undefined, utf8(HOLDER_ROOT_INFO), 32);
    return { secretKey, publicKey: ed25519.getPublicKey(secretKey) };
}
