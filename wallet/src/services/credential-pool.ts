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
import { IssuanceRefused, requestCredentials } from './oid4vci';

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

/** After a verifier answered that it does not issue, how long no fill is tried. */
export const UNAVAILABLE_BACKOFF_MS = 60 * 60 * 1000;
let unavailableUntil = 0;

/** Fill the pool from a source proof. One fill at a time; a failure is logged, never thrown. */
export function fillPoolFrom(sourceProof: unknown): Promise<void> {
    const audience = issuerOf(sourceProof);
    if (!audience) {
        console.warn('[credential-pool] a source proof without an https issuer: no credentials asked for');
        return Promise.resolve();
    }
    const run = async () => {
        // A verifier that does not issue yet (503 before its cut-off) is not
        // asked again by every source check.
        if (Date.now() < unavailableUntil) return;
        try {
            // The store is opened only once the verifier has answered the
            // nonce: nothing is created or changed on this phone before.
            const kept = await requestCredentials({ audience, sourceProof, afterNonce: async () => void (await openStoreChecked()) });
            console.log(`[credential-pool] ${kept.length} credentials kept`);
        } catch (e) {
            if (e instanceof IssuanceRefused && e.reason === 'unavailable') unavailableUntil = Date.now() + UNAVAILABLE_BACKOFF_MS;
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
