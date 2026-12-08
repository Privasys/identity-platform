// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * An enclave's GPU, as its attestation says. tdx-gpu evidence must come with
 * the attestation service's GPU verdict, verified: a missing verdict is a
 * refusal, never "no GPU" (Security, 2026-12-08). Pure, so the stores and the
 * sign-in finish can use it without the native module.
 */

import type { AttestationResult } from '../../modules/native-ratls/src/NativeRaTls.types';

/** Whether a result says the enclave has a GPU: known only from a full
 *  verification (evidence family present), undefined from a certificate alone. */
export function hasGpu(result: Pick<AttestationResult, 'evidence_family'>): boolean | undefined {
    return result.evidence_family ? result.evidence_family === 'tdx-gpu' : undefined;
}

/** Why a verified result's GPU cannot be trusted, or null when it can (or there is none). */
export function gpuProblem(result: Pick<AttestationResult, 'evidence_family' | 'gpu'>): string | null {
    if (result.evidence_family !== 'tdx-gpu') return null;
    if (!result.gpu) return 'the enclave has a GPU, and no GPU verdict came with its attestation';
    if (result.gpu.verified !== true) return `the enclave's GPU was not verified (${result.gpu.status || 'no status'})`;
    return null;
}
