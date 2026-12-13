// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Filling the credential pool (F5): when a source check returns a source
 * proof, credentials are requested from it (services/oid4vci) and kept
 * (services/credential-store), in the background of the check that just
 * succeeded. A failure costs the holder nothing now: the pool is filled again
 * at the next check or sign-in.
 *
 * The audience of the proofs is the verifier that signed the source proof:
 * its iss, an https origin.
 */

import { base64urlToBytes } from '@/utils/encoding';

import { setSourceProofListener } from './attribute-verifier';
import { openStoreChecked } from './credential-reset';
import { requestCredentials } from './oid4vci';

/**
 * The https origin a source proof names as its issuer, or null. Used ONLY as
 * the aud value of the proofs: no network target is ever derived from it (the
 * requests go to the configured verifier on its attested channel).
 */
export function issuerOf(sourceProof: unknown): string | null {
    const payload = (sourceProof as { payload?: unknown } | null)?.payload;
    if (typeof payload !== 'string') return null;
    try {
        const iss = JSON.parse(new TextDecoder().decode(base64urlToBytes(payload)))?.iss;
        if (typeof iss !== 'string') return null;
        const u = new URL(iss);
        return u.protocol === 'https:' && u.origin === iss ? iss : null;
    } catch {
        return null;
    }
}

let filling: Promise<void> | null = null;

/** Fill the pool from a source proof. One fill at a time; a failure is logged, never thrown. */
export function fillPoolFrom(sourceProof: unknown): Promise<void> {
    const audience = issuerOf(sourceProof);
    if (!audience) {
        console.warn('[credential-pool] a source proof without an https issuer: no credentials asked for');
        return Promise.resolve();
    }
    const run = async () => {
        try {
            await openStoreChecked();
            const kept = await requestCredentials({ audience, sourceProof });
            console.log(`[credential-pool] ${kept.length} credentials kept`);
        } catch (e) {
            console.warn(`[credential-pool] no credentials this time: ${e instanceof Error ? e.message : String(e)}`);
        }
    };
    filling = (filling ?? Promise.resolve()).then(run, run);
    return filling;
}

/** At start-up: every new source proof fills the pool. */
export function startCredentialPool(): void {
    setSourceProofListener((proof) => void fillPoolFrom(proof));
}
