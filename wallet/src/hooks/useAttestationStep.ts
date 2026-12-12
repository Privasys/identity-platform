// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * The attestation step of the connect flow: inspect the app's certificate,
 * verify it with the attestation service or trust a cached record, and hold
 * what the approval screen shows about it.
 *
 * `attest` returns what it established as well as storing it, so a caller
 * that goes straight on to sign in, in the same tick, passes the returned
 * value along instead of reading state React has not committed yet.
 */

import { useCallback, useState } from 'react';
import { Alert } from 'react-native';
import { useTranslation } from 'react-i18next';

import type { AttestationVerificationLevel, VerificationState } from '@/components/AttestationView';
import { getAttestationServerToken } from '@/services/app-attest';
import { attestEnclave, hasGpu, inspectAttestation } from '@/services/attestation';
import { diffTrustedAttestation, type AttestationDiff } from '@/services/attestation-diff';
import { resolveDependencyConsent, type DependencyConsentItem } from '@/services/dependency-consent';
import { appIdFromOids, fetchRunningAppReleases, type OsRelease, type WorkloadRelease } from '@/services/release-provenance';
import type { QRPayload } from '@/services/sign-in-payload';
import { useSettingsStore } from '@/stores/settings';
import { useTrustedAppsStore, type TrustedApp } from '@/stores/trusted-apps';
import type { AttestationResult } from '../../modules/native-ratls/src/NativeRaTls.types';

/**
 * Re-verification cadence for already-trusted enclaves. Each round-trip to
 * the attestation service spends one App Attest assertion (rate-limited per
 * device per day) and adds latency to the sign-in; a fresher verification
 * narrows the window in which a compromised enclave could ride on a stale
 * local trust record. So:
 *
 *   - first connect to an enclave: always a full verification;
 *   - later connects: a full verification when the last one is older than
 *     REVERIFY_TTL_MS, or with probability REVERIFY_RANDOM_P, so trust is
 *     sampled even within the TTL.
 */
const REVERIFY_TTL_MS = 24 * 60 * 60 * 1000;
const REVERIFY_RANDOM_P = 0.1;

/** What the flow holds about the app it attested. */
export interface Attested {
    /**
     * The attestation the flow goes on with: what the service verified, the
     * cached-trusted certificate, or, when verification was unreachable or
     * invalid, the certificate as inspected. Null for a non-enclave RP.
     */
    result: AttestationResult | null;
    /** The host attested, which a challenge re-verifies. */
    target: string | null;
    /**
     * Whether `result` is what the attestation service verified in this flow,
     * as opposed to a certificate that was only inspected (the cached fast
     * path, or a verification that was unreachable or invalid).
     */
    verified: boolean;
}

export const NOT_ATTESTED: Attested = { result: null, target: null, verified: false };

/**
 * What `attest` established.
 *
 * - `non-enclave`: the certificate carried no TEE measurements; an ordinary
 *   FIDO2 RP, where attestation does not apply.
 * - `unverified`: the attestation service was unreachable or returned a bad
 *   verdict; the approval screen shows its recovery choices.
 * - `verified`: verified now, or trusted from a cached record that matched.
 *   `trustedApp` is the existing record, if any, and `cachedMatch` whether
 *   the certificate matched it.
 */
export type AttestOutcome =
    | { kind: 'non-enclave' }
    | { kind: 'unverified'; attested: Attested }
    | { kind: 'verified'; attested: Attested; cachedMatch: boolean; trustedApp: TrustedApp | undefined };

export function useAttestationStep() {
    const { t } = useTranslation();
    const { getApp, isAttestationMatch, addOrUpdate: addTrustedApp } = useTrustedAppsStore();
    const verificationMode = useSettingsStore((s) => s.verificationMode);

    const [attested, setAttested] = useState<Attested>(NOT_ATTESTED);
    const [attestationChanged, setAttestationChanged] = useState(false);
    // Field-level breakdown of WHAT changed against the trusted record (app
    // code, config, platform), for the attestation-changed screen's title,
    // summary and "What changed" card.
    const [attestationDiff, setAttestationDiff] = useState<AttestationDiff | null>(null);
    // How the current attestation was established. Drives the badge in
    // AttestationView so the holder can tell a fresh attestation-service
    // round-trip from a cache hit, and so neither is silently accepted when the
    // target is a non-enclave service:
    //   - `fresh-as-verified`: verified now by the attestation service with an
    //     App Attest-bound token;
    //   - `cached-trusted`: the measurements match a verified record still
    //     within REVERIFY_TTL_MS, and the service was not contacted;
    //   - `non-enclave`: no TEE measurements, so attestation does not apply.
    const [verificationLevel, setVerificationLevel] = useState<AttestationVerificationLevel | null>(null);
    // The verification outcome (mode, challenged, and any failure) driving the
    // AttestationView recovery UX. Null means AttestationView reads
    // attestation.valid.
    const [verification, setVerification] = useState<VerificationState | null>(null);
    const [challengeInFlight, setChallengeInFlight] = useState(false);
    // Published-release links (best-effort, from release provenance) so the
    // approval screens can link to the reviewable code behind the measurements.
    const [releases, setReleases] = useState<{ workload?: WorkloadRelease; os?: OsRelease } | null>(null);
    // Attested cross-enclave dependencies this enclave declares (OID 7.1),
    // classified against the approval cache and resolved to published-build
    // provenance, for the approval screen.
    const [dependencyItems, setDependencyItems] = useState<DependencyConsentItem[]>([]);

    /** Clear what a previous run of the step showed. */
    const reset = useCallback(() => {
        setReleases(null);
        setVerification(null);
    }, []);

    /** There is no enclave to attest: an ordinary FIDO2 RP. */
    const markNonEnclave = useCallback(() => {
        setVerificationLevel('non-enclave');
    }, []);

    /**
     * Attest `target` for `payload`. Throws when the target cannot be reached,
     * or when a sealed sign-in (session-relay, voucher-only) meets a
     * certificate with no measurements to bind to.
     */
    const attest = useCallback(
        async (payload: QRPayload, target: string): Promise<AttestOutcome> => {
            // Step 1: inspect the certificate. inspect() does NOT contact the
            // attestation service: it does the TLS handshake and parses any
            // RA-TLS extensions out of whatever certificate the target
            // presented. This is how an enclave service (mrenclave/mrtd
            // populated) is told apart from a standard FIDO2 RP behind a
            // public certificate (github.com, google.com), both legitimate
            // targets for the wallet.
            let inspectResult: AttestationResult;
            try {
                inspectResult = await inspectAttestation(target);
            } catch (inspectErr: any) {
                console.error(`[CONNECT] inspect() failed for ${target}: ${inspectErr.message}`);
                throw new Error(
                    `Could not connect to ${target}: ${inspectErr.message}`
                );
            }

            const hasMeasurements = !!(inspectResult.mrenclave || inspectResult.mrtd);

            // Session-relay strictly requires verified enclave measurements:
            // the FIDO2 challenge is bound to quote_hash so the relying party
            // can prove the sealed-CBOR transport reached the attested
            // appHost. A non-attested certificate (typically the gateway
            // falling back to its public LE wildcard because the wallet's
            // RA-TLS client did not advertise the `privasys-ratls/1` ALPN)
            // leaves nothing to bind, so this fails fast with a clear message.
            if ((payload.mode === 'session-relay' || payload.mode === 'voucher-only') && !hasMeasurements) {
                console.error(
                    `[CONNECT] session-relay attestation missing — ` +
                    `target=${target} served a non-attested cert ` +
                    `(subject=${(inspectResult as any).cert_subject ?? 'unknown'}). ` +
                    `Most likely cause: the wallet's RA-TLS client did not advertise ` +
                    `the privasys-ratls/1 ALPN, so the gateway terminated the handshake ` +
                    `with its public Let's Encrypt cert.`
                );
                throw new Error(
                    `${target} did not present an attested certificate. ` +
                    `Session-relay sign-in cannot proceed without enclave measurements.`
                );
            }

            // Step 2a: non-enclave path. A standard FIDO2 RP, where no
            // attestation applies. A supported flow, not a fallback: the
            // wallet acts as a passkey for sites like github.com too.
            if (!hasMeasurements) {
                console.log(`[CONNECT] target ${target} is non-enclave (no TEE measurements) — proceeding without attestation`);
                return { kind: 'non-enclave' };
            }

            // Published-release links for the approval screens (best-effort,
            // in parallel with verification). The app id is in the cert's
            // OID 4.1 whatever the verify outcome, so the holder can review
            // the code even when deciding on a changed or failed enclave.
            const relAppId = appIdFromOids(inspectResult.custom_oids);
            if (relAppId) {
                void fetchRunningAppReleases(relAppId, target).then((r) => {
                    if (r && (r.workload_release?.url || r.os_release?.url)) {
                        setReleases({ workload: r.workload_release, os: r.os_release });
                    }
                });
            }

            // Attested dependencies this enclave declares, for the approval
            // screen (best-effort, in parallel): decoded, classified against
            // the approval cache and gated on published-build provenance.
            setDependencyItems([]);
            void resolveDependencyConsent(inspectResult.custom_oids, target)
                .then(setDependencyItems)
                .catch(() => setDependencyItems([]));

            // Step 2b: enclave path. Cached trust or a fresh round-trip to the
            // attestation service, by REVERIFY_TTL_MS and REVERIFY_RANDOM_P.
            const trustedApp = getApp(target);
            const cachedMatch =
                !!trustedApp &&
                isAttestationMatch(target, {
                    mrenclave: inspectResult.mrenclave,
                    mrtd: inspectResult.mrtd,
                    // The runtime measurement registers are included so a
                    // platform upgrade that moves ONLY the RTMRs (a
                    // kernel/initrd bump that rotates the session-relay
                    // enc_pub while MRTD is unchanged) breaks the cached
                    // match and routes to the platform-changed approval,
                    // instead of silently fast-pathing onto a dead session.
                    rtmr1: inspectResult.rtmr1,
                    rtmr2: inspectResult.rtmr2,
                    codeHash: inspectResult.workload_code_hash,
                    configRoot: inspectResult.workload_config_merkle_root,
                });
            const cacheAgeMs = trustedApp ? Date.now() - trustedApp.lastVerified * 1000 : Infinity;
            const sampledForReverify = Math.random() < REVERIFY_RANDOM_P;
            // An enclave with a GPU is verified fresh every time: the cache
            // stands for the CPU's measurements, never for the GPU.
            const knownGpu = trustedApp?.gpu === true;
            const reverifyDue =
                !cachedMatch ||
                knownGpu ||
                cacheAgeMs > REVERIFY_TTL_MS ||
                sampledForReverify;

            let result: AttestationResult;
            let level: AttestationVerificationLevel;
            if (reverifyDue) {
                // Full verification through the attestation service, in the
                // holder's chosen mode (deterministic by default, or
                // challenge, evidence bound to this TLS session). Mandatory on
                // first connect and on periodic refresh.
                const asToken = await getAttestationServerToken();
                const reason = !trustedApp
                    ? 'first connect'
                    : !cachedMatch
                        ? 'cert measurements changed'
                        : knownGpu
                        ? 'enclave with a GPU'
                        : cacheAgeMs > REVERIFY_TTL_MS
                            ? `cache age ${Math.round(cacheAgeMs / 60000)}m exceeds TTL`
                            : 'random sample';
                console.log(`[CONNECT] attest (${reason}) mode=${verificationMode}`);
                // Whichever TEE family inspect() identified: a fixed 'sgx'
                // would fail TDX containers with "expected SGX quote".
                const outcome = await attestEnclave(target, {
                    tee: inspectResult.tee_type ?? 'sgx',
                    mode: verificationMode,
                    attestationServerToken: asToken,
                });
                if (outcome.status !== 'verified' || !outcome.result) {
                    // A GPU nobody vouched for, or an enclave known to have a
                    // GPU without the service's verdict: no "continue anyway"
                    // and no override.
                    if (outcome.gpuRefused || (knownGpu && outcome.status !== 'error')) {
                        throw new Error(
                            `${target} runs on a GPU that could not be verified: ${outcome.message ?? outcome.status}`
                        );
                    }
                    if (outcome.status === 'error') {
                        // Could not reach or handshake the enclave: nothing to
                        // proceed to, so a hard failure with a clear message.
                        throw new Error(
                            `Could not reach ${target}: ${outcome.message ?? 'connection failed'}`
                        );
                    }
                    // Unreachable (service down) or invalid (bad verdict): the
                    // attestation screen shows the problem and the inspected
                    // certificate, and refuses: nothing proceeds without every
                    // attestation server's confirmation.
                    console.warn(
                        `[CONNECT] attestation ${outcome.status} for ${target}: ${outcome.message}`
                    );
                    const unverified: Attested = { result: inspectResult, target, verified: false };
                    setAttested(unverified);
                    setVerificationLevel(null);
                    setVerification({
                        status: outcome.status,
                        mode: outcome.mode,
                        challenged: outcome.challenged,
                        message: outcome.message,
                        deviceUnattested: outcome.deviceUnattested,
                        classicalKeyExchange: outcome.kind === 'classical_key_exchange',
                    });
                    setAttestationChanged(false);
                    return { kind: 'unverified', attested: unverified };
                }
                result = outcome.result;
                setVerification({ status: 'verified', mode: outcome.mode, challenged: outcome.challenged });
                level = 'fresh-as-verified';
            } else {
                console.log(
                    `[CONNECT] cached attestation trusted (last AS verify ${Math.round(cacheAgeMs / 60000)}m ago, ` +
                    `within ${REVERIFY_TTL_MS / 60000}m TTL)`
                );
                result = inspectResult;
                level = 'cached-trusted';
                // Verified from cache, deterministic by nature; the challenge
                // button (deterministic mode) still lets the holder demand a
                // fresh liveness proof.
                setVerification({ status: 'verified', mode: verificationMode, challenged: false });
            }

            const measurement = result.mrenclave ?? result.mrtd ?? '(none)';
            const measurementLabel = result.mrenclave ? 'mrenclave' : 'mrtd';
            console.log(`[CONNECT] attestation OK [${level}] — tee=${result.tee_type ?? 'unknown'} ${measurementLabel}=${measurement.substring(0, 16)}...`);

            const verified: Attested = { result, target, verified: level === 'fresh-as-verified' };
            setAttested(verified);
            setVerificationLevel(level);

            // After a fresh verification, the trusted-apps record's
            // lastVerified moves on even when the flow goes straight to
            // FIDO2; otherwise REVERIFY_TTL_MS would force a round-trip on
            // every connect after the TTL, however recently the app was used.
            if (level === 'fresh-as-verified' && cachedMatch && trustedApp) {
                addTrustedApp({
                    ...trustedApp,
                    gpu: hasGpu(result),
                    lastVerified: Math.floor(Date.now() / 1000),
                });
            }

            if (!cachedMatch && trustedApp) {
                setAttestationChanged(true);
                setAttestationDiff(diffTrustedAttestation(trustedApp, result));
            }
            return { kind: 'verified', attested: verified, cachedMatch, trustedApp };
        },
        [getApp, isAttestationMatch, addTrustedApp, verificationMode],
    );

    /**
     * "Challenge this enclave": force a fresh challenge-mode re-verification
     * of the enclave on screen. The enclave produces a fresh quote bound to
     * this TLS connection's exporter value, proving liveness and binding the
     * attestation to this exact session. Offered on the approval screen when
     * the default mode is deterministic.
     */
    const challenge = useCallback(async () => {
        const { target, result: att } = attested;
        if (!target || !att) return;
        setChallengeInFlight(true);
        try {
            const asToken = await getAttestationServerToken();
            const outcome = await attestEnclave(target, {
                tee: att.tee_type ?? 'sgx',
                mode: 'challenge',
                attestationServerToken: asToken,
            });
            if (outcome.status === 'verified' && outcome.result) {
                setAttested({ result: outcome.result, target, verified: true });
                setVerificationLevel('fresh-as-verified');
                setVerification({ status: 'verified', mode: 'challenge', challenged: true });
            } else if (outcome.status === 'error') {
                // Lost the connection mid-challenge: keep the prior view and
                // say the challenge could not run.
                Alert.alert(
                    t('drive.challengeFailedTitle'),
                    outcome.message ?? t('connect.enclaveUnreachable')
                );
            } else {
                // The challenge surfaced a problem (or the service was down):
                // shown inline, and the connection is refused.
                setVerification({
                    status: outcome.status,
                    mode: outcome.mode,
                    challenged: outcome.challenged,
                    message: outcome.message,
                    deviceUnattested: outcome.deviceUnattested,
                });
            }
        } finally {
            setChallengeInFlight(false);
        }
    }, [attested, t]);

    return {
        attested,
        attestationChanged,
        attestationDiff,
        verificationLevel,
        verification,
        challengeInFlight,
        releases,
        dependencyItems,
        reset,
        markNonEnclave,
        attest,
        challenge,
    };
}
