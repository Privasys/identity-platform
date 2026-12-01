// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * The longest a call to the identity verifier may take. The selfie match is the
 * slowest step, seconds when it works; a connection that stalls instead left
 * the holder on "Verifying your identity in the enclave…" with no end
 * (Android tester, 2026-12-01).
 */
export const VERIFIER_TIMEOUT_MS = 90_000;

/** A call to the identity verifier that did not answer in time. */
export class VerifierTimeoutError extends Error {
    constructor(path: string) {
        super("The identity verifier didn't answer in time. Check your connection and try again.");
        this.name = 'VerifierTimeoutError';
        console.warn(`[KYC] POST ${path} timed out after ${VERIFIER_TIMEOUT_MS / 1000} s`);
    }
}

/** A call that throws VerifierTimeoutError once VERIFIER_TIMEOUT_MS has passed. */
export function withVerifierTimeout<T>(call: Promise<T>, path: string, ms: number = VERIFIER_TIMEOUT_MS): Promise<T> {
    let timer: ReturnType<typeof setTimeout> | undefined;
    const timeout = new Promise<never>((_, reject) => {
        timer = setTimeout(() => reject(new VerifierTimeoutError(path)), ms);
    });
    return Promise.race([call, timeout]).finally(() => clearTimeout(timer));
}
