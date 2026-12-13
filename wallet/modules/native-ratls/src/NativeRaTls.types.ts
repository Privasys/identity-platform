// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

export interface AttestationResult {
    valid: boolean;
    /** The TLS group the connection used, e.g. "X25519MLKEM768" (1.2.0 and later). */
    key_exchange_group?: string;
    tee_type?: 'sgx' | 'tdx' | 'sev-snp' | 'nvidia-gpu';
    mrenclave?: string;
    mrsigner?: string;
    mrtd?: string;
    // TDX runtime measurement registers 1 and 2. With MRTD these are the
    // platform-runtime fingerprint the session-relay enc_pub is pinned to
    // (management-service hashes MRTD|RTMR1|RTMR2), so a platform roll that
    // moves ONLY the RTMRs — a routine kernel/initrd bump — still rotates the
    // sealed session. The wallet persists + diffs them so that rotation
    // surfaces as a "platform upgraded, re-approve" ceremony rather than a
    // silent session failure. Present only for TDX quotes.
    rtmr1?: string;
    rtmr2?: string;

    // Platform / VM-wide OIDs (.65230.1.x, .65230.2.x).
    config_merkle_root?: string;
    combined_workloads_hash?: string;
    dek_origin?: string;
    attestation_servers_hash?: string;

    // Per-workload OIDs (.65230.3.x).
    workload_config_merkle_root?: string;
    workload_code_hash?: string;
    workload_image_ref?: string;
    workload_key_source?: string;

    quote_verification_status?: string;
    advisory_ids?: string[];
    /** The evidence family of an attested connection ("sgx", "tdx",
     *  "tdx-gpu"), where `tee_type` names only the CPU TEE (ra-tls-clients 0.17). */
    evidence_family?: string;
    /** The attestation service's NVIDIA GPU verdict, for tdx-gpu evidence. */
    gpu?: GpuVerdict;
    cert_subject: string;
    cert_not_before: string;
    cert_not_after: string;
    custom_oids?: Array<{ oid: string; label: string; value_hex: string }>;
}

/**
 * The attestation service's GPU verdict. `verified`: a genuine NVIDIA GPU in
 * confidential-computing mode, with a report bound to this evidence.
 * `measurements_verified`: its firmware and driver also match NVIDIA's signed
 * reference values.
 */
export interface GpuVerdict {
    verified: boolean;
    measurements_verified: boolean;
    status: string;
    message: string;
    error: string;
    gpu_uuid: string;
    driver: string;
    vbios: string;
    cc_environment: string;
}

export interface VerificationPolicy {
    tee: 'sgx' | 'tdx' | 'sev-snp' | 'nvidia-gpu';
    mrenclave?: string;
    mrsigner?: string;
    mrtd?: string;
    /**
     * RA-TLS v2 attestation mode. `challenge` (the default) binds the enclave's
     * evidence to this connection's TLS exporter value; `deterministic` accepts
     * the enclave's cached quote (bound to its key and quote time); `none`
     * skips the evidence exchange.
     */
    attestation?: 'deterministic' | 'challenge' | 'none';
    attestation_server?: string;
    attestation_server_token?: string;
    /**
     * `require_hybrid` offers the hybrid post-quantum group (X25519MLKEM768)
     * alone: a server without it fails as `classical_key_exchange`. `prefer`
     * (the library's default) offers it first. Library v1.2.0 and later.
     */
    key_exchange?: KeyExchange;
}

/** How the TLS key exchange is chosen (ra-tls-clients 1.2.0 and later). */
export type KeyExchange = 'prefer' | 'require_hybrid';

/**
 * Failure category returned by the native RA-TLS layer, so callers can pick the
 * right recovery UX:
 *  - `as_unreachable` — attestation service down/timeout/uninterpretable; no
 *    clear verdict → offer the user "continue anyway".
 *  - `quote_invalid` — the quote itself failed a local check (measurement,
 *    report_data/binder, TEE, image profile) → a definite bad verdict.
 *  - `as_rejected` — the attestation service returned a clear negative verdict.
 *  - `connection` — could not reach/handshake the enclave → hard error, retry.
 *  - `config` — bad policy/arguments → programming error.
 */
export type VerifyErrorKind =
    | 'config'
    | 'connection'
    | 'quote_invalid'
    | 'as_unreachable'
    | 'as_rejected'
    /** This phone has no App Attest / Play Integrity token, so no attestation
     *  server was asked (ra-tls-clients 1.1.0 and later). */
    | 'device_unattested'
    /** The host is not the app the request was for (RequestOptions.app_id). */
    | 'app_mismatch'
    /** The server did not offer the hybrid post-quantum key exchange that
     *  was required. Terminal: never retried without it (1.2.0 and later). */
    | 'classical_key_exchange';

/** A relayed SGX quote, as the attestation servers confirmed it (verifyQuote). */
export interface QuoteVerdict {
    valid: true;
    tee_type: 'sgx';
    status: string;
    /** Lowercase hex. */
    mrenclave: string;
    /** Lowercase hex, 64 bytes. What it binds is the caller's to check. */
    report_data: string;
    advisory_ids?: string[];
    verifications?: Array<{ url: string; status: string; tcb_status?: string }>;
}

export interface AttestationError {
    error: string;
    /** Present on `verify` failures and on data-plane binding failures. */
    kind?: VerifyErrorKind;
    /** On a `verify` failure, the evidence family the enclave presented
     *  ("tdx-gpu", ...), when its evidence was fetched (ra-tls-clients 0.17.1).
     *  Unverified: used only to refuse, never to trust. */
    evidence_family?: string;
}

export interface PostResult {
    status: number;
    body: string;
    /** The TLS group the connection used, e.g. "X25519MLKEM768" (1.2.0 and later). */
    key_exchange_group?: string;
}
