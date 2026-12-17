// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * A test fixture for privasys.id (preview builds only): a KB-JWT signed by a
 * throwaway ML-DSA-65 holder key in this phone's Secure Enclave, over fixed
 * claims, so privasys.id's tests can check the phone's signatures with its own
 * library. The key is made for this, deleted after, and bound to nothing.
 */

import { bytesToBase64url } from '@/utils/encoding';

import * as NativeKeys from '../../modules/native-keys/src/index';
import { deleteHolderKey, HOLDER_KEY_AUTH_SECONDS, HOLDER_KEY_PREFIX, mlDsaJwkOf, signWithHolderKey, type MlDsaJwk } from './credential-keys';

/** base64url(SHA-256("privasys-f5-interop-vector-1~")), as Auth SDK fixed it. */
export const INTEROP_SD_HASH = 'ei5f4WOre619G_QTRnyfwVZJrvk_zR7Gun3jfrNzK0Y';

/** Whether a build of this stage offers the vector: named test stages only, so a missing or misspelled stage hides it. */
export function showsInteropVector(stage: unknown): boolean {
    return stage === 'preview' || stage === 'development';
}

/** The signing input of the fixture's KB-JWT, exactly as a presentation's is built. */
export function interopSigningInput(iat: number): string {
    const enc = (v: unknown) => bytesToBase64url(new TextEncoder().encode(JSON.stringify(v)));
    return `${enc({ alg: 'ML-DSA-65', typ: 'kb+jwt' })}.${enc({ aud: 'app-1', nonce: 'nonce-1', iat, sd_hash: INTEROP_SD_HASH })}`;
}

/** Make a throwaway key, sign the fixture, delete the key. Asks for Face ID once. */
export async function makeInteropVector(nowSeconds = Math.floor(Date.now() / 1000)): Promise<{ kb_jwt: string; jwk: MlDsaJwk }> {
    if (!(await NativeKeys.mlDsaHolderKeysAvailable())) throw new Error('this phone makes no ML-DSA keys');
    const b = new Uint8Array(16);
    crypto.getRandomValues(b);
    const id = `${HOLDER_KEY_PREFIX}mldsa65.${Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('')}`;
    try {
        const info = await NativeKeys.generateMlDsaHolderKey(id, bytesToBase64url(b), HOLDER_KEY_AUTH_SECONDS);
        const jwk = mlDsaJwkOf(info.publicKey);
        const input = interopSigningInput(nowSeconds);
        const sig = await signWithHolderKey(id, new TextEncoder().encode(input));
        return { kb_jwt: `${input}.${bytesToBase64url(sig)}`, jwk };
    } finally {
        await deleteHolderKey(id);
    }
}
