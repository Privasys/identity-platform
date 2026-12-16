// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * KYC verification service — wallet ↔ identity-verifier enclave.
 *
 * The wallet holds the raw document/biometric data; it forwards it to the
 * attested verifier enclave **only to derive** a signed Identity Verification
 * Receipt (IVR), after verifying the enclave's RA-TLS attestation first (the
 * same trust the connect flow establishes for sign-in). The enclave keeps
 * nothing; the wallet stores the IVR + per-field salts (sealed) so it can later
 * derive consented disclosure tokens (prove_*), and auto-fills its profile with
 * the verified, gov-assurance attributes.
 *
 * See the identity-verifier (KYC) design (receipt-based,
 * commit-and-prove) and the wallet improvement design
 *
 * NOTE: the document fields are supplied by the caller. Today that is a dev
 * stub; the NFC + biometric capture native module (Phase 2 §3.3) will feed the
 * real eMRTD chip data here without changing this interface.
 */

import { VerifierTimeoutError, withVerifierTimeout } from '@/services/verifier-timeout';
import { p256, sha256 } from '@/services/crypto';
import * as Crypto from 'expo-crypto';
import { deriveHolderKey } from '@/services/holder-keys';

import { getAttestationServerToken } from '@/services/app-attest';
import {
    inspectAttestation,
    attestEnclave,
    type AttestationResult
} from '@/services/attestation';
import { useSettingsStore } from '@/stores/settings';
import {
    ATTRIBUTE_MAP, attributeLabel, certifiedFieldFor, marketplaceKeyFor, setProfileValue
} from '@/services/attributes';
import { deriveAppSub } from '@/services/did';
import { derToRawEcdsa } from '@/services/encauth';
import { useProfileStore, type ProfileAttribute, type VerificationRecord } from '@/stores/profile';
import {
    bytesToBase64url as b64uBytes,
    base64urlToBytes as b64uToBytes,
    canonicalJson
} from '@/utils/encoding';
import * as SecureStore from '@/utils/storage';

import * as NativeRaTls from '../../modules/native-ratls/src/index';
import { walletCallHeaders } from './wallet-call';
import { attest, verifierPastCutOff } from './attribute-verifier';
import { ensureWia, lastWiaError, signForVerifier, verifierDevicePublicKey } from './wia';

/** Hardware-bound holder key; the IVR binds to it and prove_* requests are
 *  signed by it. Same key the wallet uses for its DID / FIDO2 signing. */

/** Sealed storage key for the KYC receipt record(s). */
const KYC_STORE_KEY = 'privasys.kyc.records';

/** Platform (management-service) API base. The wallet resolves the verifier app
 *  by name from the app store, so its origin + pinned image digest are NOT baked
 *  into the build. Defaults to the prod platform — the only live verifier
 *  deployment (the old test app is gone); override per build if a test
 *  deployment returns. */
const PLATFORM_API_BASE =
    process.env.EXPO_PUBLIC_PLATFORM_API_URL ?? 'https://api.developer.privasys.org';

/** Store name of the identity-verifier app to resolve. */
const VERIFIER_APP_NAME =
    process.env.EXPO_PUBLIC_KYC_VERIFIER_APP ?? 'privasys-identity-verifier';

/** Attestation extension carrying the workload image digest (org.privasys,
 *  1.3.6.1.4.1.65230.4.2). Pinning this is what makes "send my passport to the
 *  enclave" safe: we only talk to the published, auditable code. The resolve API
 *  returns this too; this is the default. */
const VERIFIER_IMAGE_OID = '1.3.6.1.4.1.65230.4.2';

/** Fallback verifier coordinates, used only until the app is resolvable from the
 *  store (then the resolved hostname + attested digest win). The prod app is
 *  the only live verifier, so the unset-env defaults point there;
 *  both overridable per build.
 *  Verifier v0.7.1: certifies every importable government attribute, portrait
 *  included; fail-closed biometrics since v0.3.11; the RA-TLS leaf attests the
 *  signing key at OID 5.4.3 since v0.7.1. Keep this pinned to the live
 *  deployment's image digest (OID 4.2) so the fallback attests the current
 *  enclave when the resolve API is unreachable. */
const FALLBACK_VERIFIER_ORIGIN =
    process.env.EXPO_PUBLIC_KYC_VERIFIER_ORIGIN ??
    'privasys-identity-verifier.apps.privasys.org';
const FALLBACK_VERIFIER_IMAGE_DIGEST =
    process.env.EXPO_PUBLIC_KYC_VERIFIER_DIGEST ??
    '9b9f81708ceb56d162ef50968b92f432c99df66f65b92f8f04ab8266a364fe2e';

const VERIFIER_DISPLAY = 'Privasys identity verifier';

/** Resolved verifier coordinates (origin + the image digest to pin), fetched
 *  once from the platform store and cached for the session. */
interface ResolvedVerifier {
    origin: string;
    imageOid: string;
    imageDigest: string;
}
let resolvedVerifier: ResolvedVerifier | null = null;

/**
 * Resolve the identity-verifier's deployment from the app store by name: its
 * hostname and the attested image digest to pin (OID 4.2). This replaces the
 * hard-coded origin + digest. The values are still only *hints*: verifyVerifierEnclave
 * re-verifies the enclave's RA-TLS attestation against as.privasys.org and pins
 * the digest against the certificate, so the resolve channel cannot direct the
 * wallet to an un-attested enclave. Falls back to the build defaults if the app
 * is not yet in the store or the platform is unreachable.
 */
async function resolveVerifier(): Promise<ResolvedVerifier> {
    if (resolvedVerifier) return resolvedVerifier;
    try {
        const res = await fetch(
            `${PLATFORM_API_BASE}/api/v1/apps/by-name/${encodeURIComponent(VERIFIER_APP_NAME)}/resolve`
        );
        if (res.ok) {
            const j = (await res.json()) as {
                hostname?: string;
                image_oid?: string;
                image_digest?: string;
            };
            if (j.hostname && j.image_digest) {
                resolvedVerifier = {
                    origin: j.hostname,
                    imageOid: j.image_oid || VERIFIER_IMAGE_OID,
                    imageDigest: j.image_digest.toLowerCase()
                };
                return resolvedVerifier;
            }
        }
    } catch {
        // fall through to the build fallback
    }
    resolvedVerifier = {
        origin: FALLBACK_VERIFIER_ORIGIN,
        imageOid: VERIFIER_IMAGE_OID,
        imageDigest: FALLBACK_VERIFIER_IMAGE_DIGEST
    };
    return resolvedVerifier;
}

/** Canonical document fields the enclave can certify and the wallet auto-fills.
 *  All are sourced from the passport chip (DG1 MRZ; place_of_birth from DG11) and
 *  carry 'gov' assurance — the set the wallet can present for, e.g., a one-tap
 *  flight check-in. Keys match the enclave's parse_dg1 output. */
const DOCUMENT_ATTRIBUTE_KEYS = [
    'given_name',
    'family_name',
    'birthdate',
    'nationality',
    'document_number',
    'document_type',
    'sex',
    'issuing_state',
    'doc_expiry',
    'place_of_birth',
    'personal_number'
] as const;
/** Age thresholds derived locally from the gov-verified birth date. */
const AGE_THRESHOLDS = [18, 21] as const;

/** A stored identity-verification receipt. The salts + raw fields are sensitive
 *  (together they open the commitments) and live only in sealed storage. */
export interface KycRecord {
    /** IVR JWS id (jti). */
    jti: string;
    /** The signed Identity Verification Receipt (compact JWS). */
    ivr: string;
    /** Per-field salts, so prove_* can re-open exactly one commitment. */
    salts: Record<string, string>;
    /** The raw verified document fields (kept by the wallet, never re-sent). */
    fields: Record<string, string>;
    /** Enclave measurement that signed the IVR (mrtd / mrenclave). */
    measurement: string;
    /** Attested verifier image ref, if reported. */
    imageRef?: string;
    /** Epoch seconds. */
    verifiedAt: number;
    /** Raw DG2 data group (standard base64, exactly as sent to the enclave).
     *  Kept so /prove/presence can re-open the IVR's portrait commitment and
     *  the enclave can match a FRESH selfie against this document's photo.
     *  Absent on records that predate presence support (re-verify to enable). */
    dg2?: string;
    /** The salt of the holder commitment in the IVR (base64url), so any device
     *  of the holder can have it rebound to itself. Absent on IVRs issued
     *  before holder commitments (Identity Verifier < 0.7.0). */
    holderSalt?: string;
    /** The device key (base64url SEC1) this copy of the IVR is bound to. */
    boundHolderPub?: string;
}

export interface VerifyIdentityResult {
    jti: string;
    measurement: string;
    /** The signed receipt. The caller presents its gov attributes
     *  (govAttributeCandidates) for the user to choose which to import, then
     *  applies the selection (applyGovAttributes). */
    record: KycRecord;
}

/** BAC/PACE access-key fields, MRZ form (dates YYMMDD), from the enclave OCR. */
export interface DocMrzFields {
    documentNumber: string;
    dateOfBirth: string; // YYMMDD (MRZ form) — the eMRTD chip key shape
    dateOfExpiry: string; // YYMMDD
    isScreenshot?: boolean | null;
}

/**
 * Pre-NFC MRZ read. Forwards the data-page image to the attested enclave, which
 * OCRs it with OmniMRZ — far more reliable on the OCR-B machine-readable zone
 * than on-device OCR — and returns the BAC/PACE access-key fields, check-digit
 * validated. The wallet then unlocks the chip with this enclave-grade read.
 * Attestation is re-verified (same pin as verifyIdentity) because the raw page
 * image leaves the device. Throws if the MRZ couldn't be read clearly (HTTP 422)
 * so the caller can prompt a retake.
 */
export async function readDocumentMrz(docImageBase64: string): Promise<DocMrzFields> {
    await verifyVerifierEnclave();
    // /read-mrz is WIA-gated like verify_identity from verifier v0.6.5 (the
    // enclave OCR is wallet-only, not an open document-reading service). The
    // wia + holder_pub fields are filled from the app manifest's
    // x-privasys.fill markers in postToVerifier, so this call site carries only
    // its own payload.
    const resp = await postToVerifier<{
        document_number: string;
        date_of_birth: string;
        date_of_expiry: string;
        is_screenshot?: boolean | null;
    }>('/read-mrz', { doc_image: docImageBase64 });
    return {
        documentNumber: resp.document_number,
        dateOfBirth: resp.date_of_birth,
        dateOfExpiry: resp.date_of_expiry,
        isScreenshot: resp.is_screenshot
    };
}

/** Holder public key (base64url SEC1 uncompressed P-256) for IVR binding: the verifier-facing device key, the WIA's. */
export async function getHolderPublicKey(): Promise<string> {
    return verifierDevicePublicKey();
}

interface VerifierIdentity {
    measurement: string;
    imageRef?: string;
}

export interface VerifierAttestation {
    /** RA-TLS origin (hostname) the wallet attested. */
    origin: string;
    /** Human-readable name for the "Verify Enclave" header. */
    displayName: string;
    /** Full attestation result to render in the shared AttestationView. */
    attestation: AttestationResult;
    /** Verification mode actually used. */
    mode: 'deterministic' | 'challenge';
    /** True when a fresh nonce + TLS channel binder were folded in. */
    challenged: boolean;
}

/**
 * Attest the verifier enclave: resolve it, inspect the RA-TLS cert, pin the
 * published image digest at the Identity image OID, then verify against the
 * attestation server. This is the single source of truth for "is this the
 * genuine, published identity-verifier?" — used both to gate sending any
 * document data and to render the user-facing "Verify Enclave" screen (the same
 * view shown at sign-in). Throws on a missing/mismatched digest or a failed
 * verification, so the wallet never trusts an unexpected enclave.
 */
export async function attestVerifier(
    /** Force a mode (the screen's "Challenge this enclave" passes 'challenge');
     *  defaults to the user's settings choice. */
    forceMode?: 'deterministic' | 'challenge'
): Promise<VerifierAttestation> {
    const v = await resolveVerifier();
    const inspected = await inspectAttestation(v.origin);

    const oid = inspected.custom_oids?.find((o) => o.oid === v.imageOid);
    if (!oid) {
        throw new Error(
            'verifier attestation is missing the identity image OID; refusing to send identity data'
        );
    }
    if (oid.value_hex.toLowerCase() !== v.imageDigest.toLowerCase()) {
        throw new Error(
            'verifier image digest does not match the expected published build; refusing to proceed'
        );
    }

    const asToken = await getAttestationServerToken();
    // Verify in the user's default mode (deterministic unless they opted into
    // challenge) and always through the attestation service. Throws on a
    // non-verified outcome so identity data is never sent to an enclave that
    // could not prove itself.
    const mode = forceMode ?? useSettingsStore.getState().verificationMode;
    const outcome = await attestEnclave(v.origin, {
        tee: inspected.tee_type ?? 'tdx',
        mode,
        attestationServerToken: asToken
    });
    if (outcome.status !== 'verified' || !outcome.result) {
        throw new Error(
            `verifier attestation ${outcome.status}${outcome.message ? `: ${outcome.message}` : ''}`
        );
    }
    const verified = outcome.result;

    // Rich display fields (cert, extensions) from inspect; authoritative validity,
    // measurements and image ref from the verified result.
    const attestation: AttestationResult = {
        ...inspected,
        valid: verified.valid,
        mrtd: verified.mrtd ?? inspected.mrtd,
        mrenclave: verified.mrenclave ?? inspected.mrenclave,
        workload_image_ref: verified.workload_image_ref ?? inspected.workload_image_ref,
        quote_verification_status:
            verified.quote_verification_status ?? inspected.quote_verification_status
    };
    return {
        origin: v.origin,
        displayName: VERIFIER_DISPLAY,
        attestation,
        mode: outcome.mode,
        challenged: outcome.challenged
    };
}

/**
 * Resolved verifier identity for display (origin + name) WITHOUT attesting — so
 * the consent screen can name the app + show its origin before the user agrees,
 * deferring the actual RA-TLS verification to the dedicated enclave page.
 */
export async function getVerifierInfo(): Promise<{ origin: string; displayName: string }> {
    const v = await resolveVerifier();
    return { origin: v.origin, displayName: VERIFIER_DISPLAY };
}

/**
 * The measurement + image ref of the attested verifier, for stamping into the
 * KycRecord. A thin derivation of attestVerifier() so the attestation logic
 * lives in exactly one place.
 */
async function verifyVerifierEnclave(): Promise<VerifierIdentity> {
    const { attestation } = await attestVerifier();
    return {
        measurement: attestation.mrtd ?? attestation.mrenclave ?? '',
        imageRef: attestation.workload_image_ref
    };
}

export { VerifierMissingCredentialError } from './kyc-errors';

// The verifier failure taxonomy lives in its own leaf module (no imports) so
// the rule deciding what a user is offered after a failed capture can be
// tested without the React Native runtime. Re-exported so callers are
// unaffected by where it lives.
import { VerifierHttpError, VerifierMissingCredentialError } from './kyc-errors';
import { isRetiredIvrRecord, loadRetired, proofJtiOf, retireIvrRecord } from './retired-artefacts';
export { VerifierHttpError, isRetryableCapture } from './kyc-errors';

/** A tool's declared input fields, keyed by field name (the slice of the app
 *  manifest this module needs). */
interface ManifestTool {
    endpoint?: string;
    inputSchema?: {
        properties?: Record<string, { 'x-privasys'?: { fill?: string } }>;
    };
}

/** Endpoint path -> { field name -> fill marker }, derived once per session
 *  from the app's own manifest. */
let fillPlanCache: Record<string, Record<string, string>> | null = null;

async function loadFillPlan(host: string, port: number): Promise<Record<string, Record<string, string>>> {
    if (fillPlanCache) return fillPlanCache;
    const plan: Record<string, Record<string, string>> = {};
    try {
        // Read the manifest from the app over RA-TLS, NOT from the control
        // plane: a document telling the wallet which credential to attach must
        // be as trustworthy as the code it describes. It is baked into the
        // measured image, so the pinned digest covers it.
        const res = await NativeRaTls.request('GET', host, port, '/.well-known/privasys-manifest', '');
        if (res.status >= 200 && res.status < 300) {
            const manifest = JSON.parse(res.body) as { tools?: ManifestTool[] };
            for (const tool of manifest.tools ?? []) {
                if (!tool.endpoint) continue;
                const fields: Record<string, string> = {};
                for (const [name, prop] of Object.entries(tool.inputSchema?.properties ?? {})) {
                    const fill = prop?.['x-privasys']?.fill;
                    if (fill) fields[name] = fill;
                }
                if (Object.keys(fields).length > 0) plan[tool.endpoint] = fields;
            }
            fillPlanCache = plan;
        }
    } catch {
        // Not cached: the next call reads the manifest again.
    }
    return plan;
}

/** When a POST dies mid-write (broken pipe), ask the app how it is doing with a
 *  small GET so the user sees the refusal the socket swallowed. The probe path
 *  is config-gated (NOT in the app's open path set): a frozen app answers 503,
 *  a configured one 200 — which is exactly the distinction we need. */
async function diagnoseInterruptedCall(host: string, port: number): Promise<string> {
    try {
        const res = await NativeRaTls.request('GET', host, port, '/trust-anchors/status', '');
        if (res.status === 503) {
            return 'The identity verifier is not yet configured (trust anchors pending). Try again shortly.';
        }
        if (res.status >= 200 && res.status < 300) {
            // The app is up and configured; the upload itself was cut off.
            return 'The connection to the identity verifier was interrupted while uploading. Check your network and try again.';
        }
        return `The identity verifier refused the request (HTTP ${res.status}). Try again shortly.`;
    } catch {
        return 'The identity verifier is unreachable. Check your network and try again shortly.';
    }
}

/** Populate the credential fields the manifest marks for this endpoint. Values
 *  the caller already set are never overwritten. */
async function fillCredentialFields(
    host: string,
    port: number,
    path: string,
    body: Record<string, unknown>
): Promise<Record<string, unknown>> {
    const fields = (await loadFillPlan(host, port))[path] ?? {};

    const out = { ...body };
    // The WIA is minted FIRST, whatever order the manifest lists the fields in.
    // Enrolling is the step that signs, so it is the step that discovers a key
    // the hardware has retired; doing it first means the call fails with that
    // reason rather than with a public key read from a key that cannot sign.
    const ordered = Object.entries(fields).sort(
        ([, a], [, b]) =>
            Number(b === 'wallet_instance_attestation') - Number(a === 'wallet_instance_attestation'),
    );
    for (const [name, marker] of ordered) {
        if (out[name] !== undefined && out[name] !== '') continue;
        if (marker === 'wallet_instance_attestation') {
            // ENROL here, do not merely read the cache: a WIA lives 24-72h, so
            // the first gated call of a session usually finds none. Enrolling
            // is exactly what this moment is for — the manifest says this
            // endpoint needs the credential — and it is where the biometric
            // prompt belongs. Reading the cache instead left read-mrz (the
            // first gated call since verifier v0.6.5) failing on every device
            // whose WIA had aged out. Best-effort: a failure sends no WIA and
            // the enclave states the reason.
            const wia = await ensureWia().catch(() => null);
            if (!wia) {
                // Refuse locally rather than upload. This endpoint's own
                // manifest says it needs the credential, so the call cannot
                // succeed; the runtime's gate refuses an unexempt call BEFORE
                // reading the request, and against a body the size of a
                // passport photo that arrives as a connection reset rather than
                // a status. A tester saw four "retake the photo" prompts in a
                // row for exactly this (2026-08-26).
                throw new VerifierMissingCredentialError(lastWiaError());
            }
            out[name] = wia;
        } else if (marker === 'holder_public_key') {
            out[name] = await getHolderPublicKey();
        }
        // Unknown markers are ignored: the enclave gate is the authority and
        // fails closed if something required was not filled.
    }
    return out;
}

async function postToVerifier<T>(path: string, body: unknown, voucher?: string): Promise<T> {
    const { origin } = await resolveVerifier();
    const url = new URL(`https://${origin}`);
    const host = url.hostname;
    const port = parseInt(url.port || '443', 10);
    // Fill the platform-credential fields the app's own manifest asks for
    // (x-privasys.fill), so an endpoint joining the WIA gate needs no wallet
    // release. Falls back to the historical hard-coded set when the manifest
    // is unavailable (older enclave, or the fetch failed).
    let finalBody = body;
    if (body && typeof body === 'object') {
        finalBody = await fillCredentialFields(host, port, path, body as Record<string, unknown>);
    }
    // A paid disclosure carries the relying party's voucher on a header the
    // enclave runtime verifies (and meters) before the verifier app sees the
    // request. Free proofs (a self-audience check) carry none.
    //
    // Every call also carries the wallet-originated call proof (WIA +
    // holder-key signature bound to this method and path), which is what
    // makes a free_for:["wallet"] endpoint free for calls the wallet app
    // makes itself. Omitted silently when this device has no WIA yet: the
    // call still goes through, it is simply not exempt.
    const headers: Record<string, string> = voucher ? { 'X-Privasys-Voucher': voucher } : {};
    const proof = await walletCallHeaders('POST', path);
    if (proof) Object.assign(headers, proof);
    const payload = JSON.stringify(finalBody);
    // Payload size is the first thing to know when a call to the verifier dies
    // mid-write: an uncompressed passport photo is megabytes, and a body the
    // app refuses without draining breaks the socket before any status comes
    // back. Logged for every call so the log export answers the question
    // without a second reproduction.
    console.log(`[KYC] POST ${path} -> ${origin} (${payload.length} bytes)`);
    let res: { status: number; body: string };
    try {
        res = await withVerifierTimeout(NativeRaTls.post(host, port, path, payload, headers), path);
    } catch (e: any) {
        if (e instanceof VerifierTimeoutError) throw e;
        // Older verifiers refuse a large body (e.g. the selfie) without draining
        // the request, so the refusal's status never reaches us — the socket
        // just breaks mid-write. Probe with a bodyless GET to report the app's
        // ACTUAL state instead of guessing (a broken pipe is not evidence of a
        // configuration problem).
        const msg = String(e?.message ?? e);
        console.warn(`[KYC] POST ${path} failed after ${payload.length} bytes: ${msg}`);
        if (/broken pipe|connection reset|connection closed|os error 32|reset by peer/i.test(msg)) {
            throw new Error(await diagnoseInterruptedCall(host, port));
        }
        throw e;
    }
    if (res.status === 503) {
        throw new Error(
            'The identity verifier is not yet configured (trust anchors pending). Try again shortly.'
        );
    }
    if (res.status < 200 || res.status >= 300) {
        // Typed so callers can tell a retryable capture problem (422: the OCR
        // could not read the MRZ) from one retrying cannot fix (a rejected
        // attestation, a gate refusal). Presenting the latter as "retake the
        // photo" traps the user in a loop that cannot succeed.
        const failure = new VerifierHttpError(res.status, res.body);
        console.warn(`[KYC] POST ${path}: ${failure.message}`);
        // The verifier no longer accepts the receipt this call sent (an older
        // format). Only its own answer, on this attested call, retires it.
        const sent = (body as { ivr?: unknown } | null)?.ivr;
        if (failure.reverifiesIvr && typeof sent === 'string') await retireIvr(sent);
        throw failure;
    }
    return JSON.parse(res.body) as T;
}

/**
 * Run identity verification against the enclave and auto-fill the wallet's
 * gov-assurance attributes from the result.
 *
 * @param documentFields Parsed document fields (dev stub today; NFC chip data
 *   in production). At minimum: given_name, family_name, birthdate (YYYY-MM-DD),
 *   nationality (ISO 3166-1 alpha-3).
 * @param opts.liveImageBase64 Optional live selfie for the enclave face match +
 *   liveness (DG2 ↔ live capture). Processed in-enclave, never persisted.
 */
export async function verifyIdentity(
    doc: {
        fields: Record<string, string>;
        /** EF.SOD (base64) — required by the enclave for Passive Authentication. */
        sod?: string;
        /** Raw data groups keyed by DG number ("1", "2", "15"), base64. */
        dataGroups?: Record<string, string>;
        /** Active Authentication relay (present iff the chip carries DG15): the
         *  reader's per-read challenge + the chip's signature, base64url. The
         *  enclave re-verifies it against DG15 to prove the chip is not a clone. */
        aa?: { challenge: string; signature: string; passed?: boolean };
    },
    opts: { liveImageBase64?: string; docImage?: string } = {}
): Promise<VerifyIdentityResult> {
    const enclave = await verifyVerifierEnclave();
    const holderPub = await getHolderPublicKey();

    // Enrol (or refresh) the Wallet Instance Attestation now — inside the KYC
    // flow, where a biometric is expected — so it is cached for this request and
    // the follow-up prove_* derivations. Best-effort: a failure leaves the wallet
    // WIA-less and verification proceeds (the enclave gate is fail-open until the
    // fleet enforces it).
    await ensureWia().catch(() => undefined);

    // The holder key (the same on every device of the holder) signs the device
    // key, so the IVR carries a holder commitment as well as the device
    // binding, and any of the holder's devices can have it rebound later.
    const holder = identityHolderBlock(
        new TextEncoder().encode(canonicalJson({ holder_pub: holderPub, op: 'verify_identity' })),
    );

    const resp = await postToVerifier<{
        ivr: string;
        salts: Record<string, string>;
        fields: Record<string, string>;
    }>('/verify-identity', {
        holder_pub: holderPub,
        holder: holder.block,
        fields: doc.fields,
        // The enclave certifies from the raw chip bytes (SOD + DGs); it runs
        // Passive Authentication against the configured CSCA trust anchors and
        // the DG2↔selfie face match in-enclave. `fields` is only a convenience.
        ...(doc.sod ? { sod: doc.sod } : {}),
        ...(doc.dataGroups ? { data_groups: doc.dataGroups } : {}),
        // Active Authentication (anti-clone): forward the chip's signature over
        // its per-read challenge. The enclave requires this when DG15 is
        // present (in data_groups) and re-verifies it against the chip's key.
        ...(doc.aa ? { aa: { challenge: doc.aa.challenge, signature: doc.aa.signature } } : {}),
        ...(opts.liveImageBase64 ? { live_image: opts.liveImageBase64 } : {}),
        // Data-page image → the enclave runs the heavy OCR (VIZ + MRZ) and
        // cross-references it against the chip to detect a tampered document
        // (GPG45 box 3), keeping the wallet thin. The enclave treats the chip
        // as authoritative; box 3 is skipped if no image is sent.
        ...(opts.docImage ? { doc_image: opts.docImage } : {})
    });

    const jti = decodeJwtId(resp.ivr);
    const record: KycRecord = {
        jti,
        ivr: resp.ivr,
        salts: resp.salts ?? {},
        fields: resp.fields ?? doc.fields,
        measurement: enclave.measurement,
        imageRef: enclave.imageRef,
        verifiedAt: Math.floor(Date.now() / 1000),
        // Keep the DG2 the enclave committed to (salts.picture_dg2), so a
        // later /prove/presence can re-open the portrait commitment.
        ...(doc.dataGroups?.['2'] ? { dg2: doc.dataGroups['2'] } : {}),
        holderSalt: holder.salt,
        boundHolderPub: holderPub,
    };
    await saveKycRecord(record);

    return { jti, measurement: enclave.measurement, record };
}

// The legal names from the document go to dedicated *_id attributes — never
// overwrite the holder's preferred everyday name (e.g. "Bertrand" vs the
// passport's legal "BERTRAND FRANCOIS"). The wallet then *asks* whether to adopt
// the ID name (see kyc-capture). Other fields store under their own key.
//
// `govKey` is the referential's own answer to "where does the government-backed
// reading of this attribute live", so the mapping is read rather than restated:
// a second hand-maintained copy of that fact is how the disclosure and the
// stored value drift apart. Keys with no self-asserted twin to protect
// (document_number, sex, ...) have no govKey and keep their own name.
//
// birthdate and nationality gained a twin after profiles already held them under
// the bare key. Those profiles are not migrated and do not need to be: govValueKey
// answers a request for `birthdate_id` from a stored `birthdate` when that value
// is document-sourced, so the holder is never asked to re-scan a passport the
// wallet has already certified.
const govStoreKey = (field: string): string => ATTRIBUTE_MAP[field]?.govKey ?? field;

function govRecord(record: KycRecord): VerificationRecord {
    return {
        verifier: 'privasys-kyc',
        verifierDisplayName: VERIFIER_DISPLAY,
        method: 'kyc_enclave',
        assurance: 'gov',
        verifiedAt: record.verifiedAt,
    };
}

/** Image data-URI for the DG2 portrait (raw base64 from the chip). */
export function portraitDataUri(b64: string): string {
    return b64.startsWith('data:') ? b64 : `data:image/jpeg;base64,${b64}`;
}

/**
 * The gov-certified attributes a verified record offers, as display rows for the
 * import-selection sheet (so the user chooses what to import, like the IdP import
 * flow). Includes age_over_N booleans derived from the certified DOB and, when
 * supplied, the ID portrait as `picture_id` (Photo (ID)).
 */
export function govAttributeCandidates(
    record: KycRecord,
    portraitBase64?: string
): ProfileAttribute[] {
    const out: ProfileAttribute[] = [];
    const push = (key: string, value: string) =>
        out.push({ key, label: attributeLabel(key), value, source: 'document'});

    for (const key of DOCUMENT_ATTRIBUTE_KEYS) {
        const value = record.fields[key];
        if (value) push(govStoreKey(key), value);
    }
    // age_over_N: privacy-preserving boolean derived from the gov-verified DOB.
    const birthdate = record.fields.birthdate;
    if (birthdate) {
        const age = ageFromBirthdate(birthdate);
        if (age != null)
            for (const t of AGE_THRESHOLDS) push(`age_over_${t}`, age >= t ? 'true' : 'false');
    }
    if (portraitBase64) push('picture_id', portraitDataUri(portraitBase64));
    return out;
}

/** Apply the user-selected gov attributes to the profile at gov assurance. */
export function applyGovAttributes(
    record: KycRecord,
    selected: Set<string>,
    portraitBase64?: string
): string[] {
    const store = useProfileStore.getState();
    const filled: string[] = [];
    for (const attr of govAttributeCandidates(record, portraitBase64)) {
        if (!selected.has(attr.key)) continue;
        setProfileValue(store, attr.key, attr.value, 'document', {
            verifications: [govRecord(record)]
        });
        filled.push(attr.key);
    }
    return filled;
}

/** Whole years between a YYYY-MM-DD birth date and today, or null if unparseable. */
function ageFromBirthdate(birthdate: string): number | null {
    const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(birthdate);
    if (!m) return null;
    const [y, mo, d] = [Number(m[1]), Number(m[2]), Number(m[3])];
    const now = new Date();
    let age = now.getFullYear() - y;
    if (now.getMonth() + 1 < mo || (now.getMonth() + 1 === mo && now.getDate() < d)) age -= 1;
    return age;
}

/** Extract the `jti` claim from a compact JWS without verifying it (the enclave
 *  already signed it; the signature is checked by relying parties / prove_*). */
function decodeJwtId(jws: string): string {
    try {
        const payload = jws.split('.')[1];
        const b64 = payload.replace(/-/g, '+').replace(/_/g, '/');
        const json = atob(b64 + '='.repeat((4 - (b64.length % 4)) % 4));
        return (JSON.parse(json).jti as string) ?? '';
    } catch {
        return '';
    }
}

// ── Disclosure derivations (prove_*) ────────────────────────────────────────
//
// At relay time the wallet derives a short-lived, audience-bound, enclave-signed
// disclosure token for exactly the one claim a relying party asked for, opening
// only that commitment — the raw value never leaves the wallet. Each request is
// holder-signed (the IVR is bound to the holder key) and consented.

interface SignedBase {
    ivr: string;
    sub: string;
    rp_id: string;
    nonce: string;
    ts: number;
    holder_pub: string;
    holder_sig: string;
}

/** Holder-sign canonical_json({ivr,nonce,rp_id,ts}) with the hardware key,
 *  returning base64url(64-byte raw R‖S) as the verifier expects. */
async function holderSignature(
    jti: string,
    rpId: string,
    nonce: string,
    ts: number
): Promise<string> {
    const msg = new TextEncoder().encode(canonicalJson({ ivr: jti, nonce, rp_id: rpId, ts }));
    const signature = await signForVerifier(b64uBytes(msg));
    const raw = derToRawEcdsa(b64uToBytes(signature));
    if (raw.length !== 64) throw new Error('holder_sig must be 64 bytes');
    return b64uBytes(raw);
}

async function buildSignedBase(
    record: KycRecord,
    rpId: string,
    nonce?: string,
    subject?: string
): Promise<SignedBase> {
    const profile = useProfileStore.getState().profile;
    if (!profile?.pairwiseSeed) throw new Error('Profile is not initialised');
    // The subject the relying party knows the holder by (the ID token's sub,
    // which the IdP returns at sign-in), so the disclosure and the sign-in
    // name the same person to that site and to no other. Without one (an
    // enclave that is its own relying party), the wallet's own derivation.
    const sub = subject || (await deriveAppSub(profile.pairwiseSeed, rpId));
    const n = nonce ?? b64uBytes(Crypto.getRandomBytes(16));
    const ts = Math.floor(Date.now() / 1000);
    const holderPub = await getHolderPublicKey();
    const holderSig = await holderSignature(record.jti, rpId, n, ts);
    return {
        ivr: record.ivr,
        sub,
        rp_id: rpId,
        nonce: n,
        ts,
        holder_pub: holderPub,
        holder_sig: holderSig
    };
}

async function requireRecord(): Promise<KycRecord> {
    const record = await getLatestKycRecord();
    if (!record) throw new Error('No verified identity on file. Verify your ID first.');
    return ivrForThisDevice(record);
}

// ── Holder key and rebinding (Identity Verifier >= 0.7.0) ──────────────────

/** The holder block for the Identity Verifier: its own key, derived from the
 *  seed (services/holder-keys), a salt, and that key's signature over msg. */
function identityHolderBlock(msg: Uint8Array, salt?: string): { block: { hk_pub: string; salt: string; sig: string }; salt: string } {
    const seed = useProfileStore.getState().profile?.pairwiseSeed;
    if (!seed) throw new Error('Profile is not initialised');
    const s = salt ?? b64uBytes(Crypto.getRandomBytes(16));
    const { secretKey, publicKey } = deriveHolderKey(seed, 'identity');
    return { block: { hk_pub: b64uBytes(publicKey), salt: s, sig: b64uBytes(p256.sign(msg, secretKey)) }, salt: s };
}

/** The device binding an IVR names: base64url(SHA-256(SEC1 device key)). */
function ivrBinding(ivr: string): string | undefined {
    try {
        const payload = JSON.parse(new TextDecoder().decode(b64uToBytes(ivr.split('.')[1] ?? '')));
        return typeof payload?.holder_binding === 'string' ? payload.holder_binding : undefined;
    } catch {
        return undefined;
    }
}

/**
 * The IVR, bound to this device. Device sync copies an IVR to the holder's
 * other devices, where the key it is bound to does not exist. The Identity
 * Verifier re-issues it for this device when the holder key opens its
 * commitment (nothing is re-checked). An IVR without a holder commitment
 * cannot be rebound: the ID is checked again.
 *
 * Runs only when a disclosure is about to be made, inside its biometric grace,
 * so it adds no prompt of its own.
 */
async function ivrForThisDevice(record: KycRecord): Promise<KycRecord> {
    const mine = await getHolderPublicKey();
    const mineBinding = b64uBytes(sha256(b64uToBytes(mine)));
    const boundHere = record.boundHolderPub ? record.boundHolderPub === mine : ivrBinding(record.ivr) === mineBinding;
    if (!record.holderSalt) {
        throw new Error('This ID check is from an older version of the wallet. Check your ID again.');
    }
    if (boundHere) return record;

    const { challenge } = await postToVerifier<{ challenge: string }>('/rebind-challenge', {});
    const msg = new TextEncoder().encode(canonicalJson({ challenge, ivr: record.jti, op: 'rebind' }));
    const holder = identityHolderBlock(msg, record.holderSalt);
    const deviceSig = b64uBytes(derToRawEcdsa(b64uToBytes(await signForVerifier(b64uBytes(msg)))));
    const resp = await postToVerifier<{ ivr: string }>('/rebind', {
        ivr: record.ivr,
        challenge,
        holder_pub: mine,
        holder_sig: deviceSig,
        holder: holder.block,
    });
    const jti = JSON.parse(new TextDecoder().decode(b64uToBytes(resp.ivr.split('.')[1] ?? ''))).jti as string;
    const rebound: KycRecord = { ...record, jti, ivr: resp.ivr, holderSalt: holder.salt, boundHolderPub: mine };
    const others = (await loadKycRecords()).filter((r) => r.jti !== record.jti && r.jti !== jti);
    await SecureStore.setItemAsync(KYC_STORE_KEY, JSON.stringify([rebound, ...others]));
    return rebound;
}

/** The receipt fields the attribute verifier proves (its sources/ivr.go),
 *  by the identity verifier's names. picture_id goes only when the holder asks. */
const IVR_PROVEN_FIELDS = [
    'given_name', 'family_name', 'birthdate', 'nationality', 'document_number', 'document_type',
    'sex', 'issuing_state', 'doc_expiry', 'place_of_birth', 'personal_number',
];
/** The attribute verifier's bound on picture_id (base64url text). */
const IVR_MAX_PICTURE = 100 << 10;

/**
 * What the attribute verifier is sent for kind "ivr": the receipt, and each
 * field it proves that the receipt committed to, its value byte for byte as
 * the identity verifier returned it and its salt as stored. The portrait
 * (picture_id) only when the holder asked for it (`includePicture`), and the
 * presence commitment (picture_dg2) never.
 */
export function ivrAttestMaterial(record: KycRecord, { includePicture = false }: { includePicture?: boolean } = {}): {
    ivr: string;
    fields: Record<string, { value: string; salt: string }>;
    include_picture: boolean;
} {
    const fields: Record<string, { value: string; salt: string }> = {};
    for (const name of IVR_PROVEN_FIELDS) {
        const value = record.fields[name];
        const salt = record.salts[name];
        if (typeof value === 'string' && value !== '' && typeof salt === 'string' && salt) fields[name] = { value, salt };
    }
    const picture = record.fields.picture_id;
    const pictureSalt = record.salts.picture_id;
    const sendPicture =
        includePicture && typeof picture === 'string' && !!picture && !!pictureSalt && picture.length <= IVR_MAX_PICTURE;
    if (sendPicture) fields.picture_id = { value: picture, salt: pictureSalt };
    return { ivr: record.ivr, fields, include_picture: sendPicture };
}

/**
 * Have the attribute verifier prove the ID check's details, so verifier
 * credentials are issued for them (its source proof fills the pool, as for an
 * email). The receipt is bound to this device first, with the identity
 * verifier, when it came from another phone. One device signature, so one
 * biometric at most, for every detail at once. Nothing is asked before the
 * verifier's cut-off, where kind "ivr" is refused. The portrait only when the
 * holder asked for it, from its own action.
 */
export async function credentialsFromIdCheck({ includePicture = false }: { includePicture?: boolean } = {}): Promise<boolean> {
    const latest = await getLatestKycRecord();
    // Without its holder salt the receipt cannot be bound to this holder.
    if (!latest?.holderSalt) return false;
    if ((await verifierPastCutOff()) !== true) return false;
    const record = await ivrForThisDevice(latest);
    if (!record.holderSalt) return false;
    const material = ivrAttestMaterial(record, { includePicture });
    if (Object.keys(material.fields).length === 0) throw new Error('ID check: no detail the verifier proves');
    await attest('ivr', material, record.holderSalt, { holder: 'identity' });
    return true;
}

/** prove_age_over: signed "age_over_N = yes/no" without revealing the birth date. */
export async function proveAgeOver(
    rpId: string,
    threshold: number,
    nonce?: string,
    voucher?: string,
    subject?: string
): Promise<string> {
    const record = await requireRecord();
    const base = await buildSignedBase(record, rpId, nonce, subject);
    const resp = await postToVerifier<{ token: string }>('/prove/age-over', {
        ...base,
        birthdate: record.fields.birthdate,
        salt: record.salts.birthdate,
        threshold
    }, voucher);
    return resp.token;
}

/** prove_age_band: signed age band (e.g. "18-20") instead of a threshold. */
export async function proveAgeBand(
    rpId: string,
    bands?: number[],
    nonce?: string,
    voucher?: string,
    subject?: string
): Promise<string> {
    const record = await requireRecord();
    const base = await buildSignedBase(record, rpId, nonce, subject);
    const resp = await postToVerifier<{ token: string }>('/prove/age-band', {
        ...base,
        birthdate: record.fields.birthdate,
        salt: record.salts.birthdate,
        ...(bands ? { bands } : {})
    }, voucher);
    return resp.token;
}

/** prove_field: signed disclosure of one certified document field. */
export async function proveField(
    rpId: string,
    field: string,
    nonce?: string,
    voucher?: string,
    subject?: string
): Promise<string> {
    const record = await requireRecord();
    const value = record.fields[field];
    const salt = record.salts[field];
    if (value == null || salt == null) {
        throw new Error(`No verified value for "${field}" in the identity receipt.`);
    }
    const base = await buildSignedBase(record, rpId, nonce, subject);
    const resp = await postToVerifier<{ token: string }>('/prove/field', {
        ...base,
        field,
        value,
        salt
    }, voucher);
    return resp.token;
}

/** Salt key of the IVR's DG2 portrait commitment (mirrors the verifier). */
export const PORTRAIT_SALT_KEY = 'picture_dg2';

/** prove_presence: fresh selfie matched in-enclave against the document
 *  portrait this IVR committed to. Proves the DOCUMENT HOLDER is present now —
 *  device biometrics only prove someone enrolled on the phone. The selfie and
 *  portrait are processed in the enclave and discarded; a non-match is a hard
 *  error (the enclave never mints a negative). */
export async function provePresence(
    rpId: string,
    selfieBase64: string,
    nonce?: string,
    voucher?: string,
    subject?: string
): Promise<string> {
    const record = await requireRecord();
    if (!record.dg2 || !record.salts[PORTRAIT_SALT_KEY]) {
        throw new Error(
            'This identity receipt predates presence support. Re-verify your ID to enable it.'
        );
    }
    const base = await buildSignedBase(record, rpId, nonce, subject);
    const resp = await postToVerifier<{ token: string }>('/prove/presence', {
        ...base,
        // The commitment is over b64url(DG2 bytes); re-derive the exact string
        // from the stored standard-base64 copy.
        dg2: b64uBytes(b64uToBytes(record.dg2)),
        salt: record.salts[PORTRAIT_SALT_KEY],
        selfie: selfieBase64
    }, voucher);
    return resp.token;
}

/** prove_document_valid: signed assertion that a genuine document was verified,
 *  disclosing no attribute. */
export async function proveDocumentValid(
    rpId: string,
    nonce?: string,
    voucher?: string,
    subject?: string
): Promise<string> {
    const record = await requireRecord();
    const base = await buildSignedBase(record, rpId, nonce, subject);
    const resp = await postToVerifier<{ token: string }>('/prove/document-valid', base, voucher);
    return resp.token;
}

/** A paid-disclosure voucher the IdP minted for the relying party (from the
 *  authorize/device payload's `disclosureVouchers`). `claims` lists the
 *  marketplace attribute keys it authorises, e.g. `privasys:age_over_18`. */
export interface DisclosureVoucher {
    token: string;
    provider_namespace?: string;
    issuer_url?: string;
    issuing_app_id?: string;
    claims: string[];
}

/** The marketplace attribute key a requested gov attribute discloses as, in the
 *  provider-namespaced form the voucher authorises. Read off the referential, so
 *  an attribute sold by a third-party provider keeps ITS namespace instead of
 *  being mislabelled `privasys:`, and an `_id` key resolves to the field the
 *  enclave actually meters. */
export function marketplaceKey(key: string): string {
    return marketplaceKeyFor(key);
}

/** Pick the voucher that authorises `key` (its `claims` cover the marketplace
 *  key), or undefined when none was minted for it (a free/self-audience proof). */
export function voucherForAttribute(
    key: string,
    vouchers?: DisclosureVoucher[]
): string | undefined {
    if (!vouchers?.length) return undefined;
    const mk = marketplaceKey(key);
    return vouchers.find((v) => v.claims?.includes(mk))?.token;
}

/**
 * Produce the right disclosure token for a requested gov-assurance attribute.
 * `age_over_N` → prove_age_over; `age_band` → prove_age_band; `document_valid`
 * → prove_document_valid; any certified field (birthdate, nationality,
 * given_name, family_name) → prove_field. When the relying party's
 * `disclosureVouchers` cover the attribute, the matching voucher rides the
 * request so the enclave meters the paid disclosure.
 *
 * The referential decides which enclave field a key opens: a request for
 * `given_name_id` is a request for the passport's `given_name` commitment, and
 * prove_field would reject the `_id` spelling as an uncertified field.
 */
export async function discloseAttribute(
    rpId: string,
    key: string,
    nonce?: string,
    vouchers?: DisclosureVoucher[],
    subject?: string
): Promise<string> {
    const voucher = voucherForAttribute(key, vouchers);
    const ageOver = /^age_over_(\d+)$/.exec(key);
    if (ageOver) return proveAgeOver(rpId, Number(ageOver[1]), nonce, voucher, subject);
    if (key === 'age_band') return proveAgeBand(rpId, undefined, nonce, voucher, subject);
    if (key === 'document_valid') return proveDocumentValid(rpId, nonce, voucher, subject);
    if (key === 'holder_present') {
        // Presence needs a live selfie ceremony — the connect flow captures it
        // and calls provePresence directly; it can never resolve as a field.
        throw new Error('holder_present requires a live selfie: use provePresence');
    }
    return proveField(rpId, certifiedFieldFor(key), nonce, voucher, subject);
}

// ── Sealed persistence ──────────────────────────────────────────────────────

export async function saveKycRecord(record: KycRecord): Promise<void> {
    // A copy of an ID check the identity verifier no longer accepts (another
    // phone, a backup) is never kept again.
    if (isRetiredIvrRecord(await loadRetired(), record)) return;
    const records = await loadKycRecords();
    const next = [record, ...records.filter((r) => r.jti !== record.jti)];
    await SecureStore.setItemAsync(KYC_STORE_KEY, JSON.stringify(next));
}

export async function loadKycRecords(): Promise<KycRecord[]> {
    const raw = await SecureStore.getItemAsync(KYC_STORE_KEY);
    if (!raw) return [];
    try {
        const parsed = JSON.parse(raw);
        return Array.isArray(parsed) ? (parsed as KycRecord[]) : [];
    } catch {
        return [];
    }
}

/** Most recent verification receipt, if any. */
export async function getLatestKycRecord(): Promise<KycRecord | null> {
    const records = await loadKycRecords();
    return records[0] ?? null;
}

/**
 * Drop the ID check whose receipt the verifier no longer accepts. When no ID
 * check is left, the attributes it certified lose their ID verification, so
 * the profile shows them as not verified and offers the ID check again.
 */
export async function retireIvr(ivr: string): Promise<void> {
    const records = await loadKycRecords();
    const kept = records.filter((r) => r.ivr !== ivr);
    if (kept.length === records.length) return;
    for (const r of records) if (r.ivr === ivr) await retireIvrRecord(r.jti, r.ivr);
    await SecureStore.setItemAsync(KYC_STORE_KEY, JSON.stringify(kept));
    console.warn('[KYC] the identity verifier asks for the ID to be checked again; the old receipt is dropped');
    if (kept.length > 0) return;
    const store = useProfileStore.getState();
    for (const attr of store.profile?.attributes ?? []) {
        if (!attr.verifications?.some((v) => v.verifier === 'privasys-kyc')) continue;
        store.updateAttributeValue(attr.key, attr.value, {
            verifications: attr.verifications.filter((v) => v.verifier !== 'privasys-kyc'),
        });
    }
}

/**
 * Remove what an import (device sync, a backup restore) brought back of the
 * artefacts a verifier no longer accepts: proofs by jti and, when the phone
 * has retired an ID check and holds none now, the ID verification of the
 * attributes, which nothing on the phone backs. Run at the end of every
 * import, after its ID check records are saved.
 */
export async function scrubRetiredArtefacts(): Promise<void> {
    const retired = await loadRetired();
    if (retired.proofJtis.length === 0 && retired.ivrs.length === 0) return;
    const noIdCheck = retired.ivrs.length > 0 && (await loadKycRecords()).length === 0;
    const store = useProfileStore.getState();
    for (const attr of store.profile?.attributes ?? []) {
        const vs = attr.verifications ?? [];
        const kept = vs.filter(
            (v) => !(v.proof && retired.proofJtis.includes(proofJtiOf(v.proof))) && !(noIdCheck && v.verifier === 'privasys-kyc'),
        );
        if (kept.length !== vs.length) store.updateAttributeValue(attr.key, attr.value, { verifications: kept });
    }
}

export async function clearKycRecords(): Promise<void> {
    await SecureStore.deleteItemAsync(KYC_STORE_KEY);
}
