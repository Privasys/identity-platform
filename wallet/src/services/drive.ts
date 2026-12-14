// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Privasys Drive — the wallet's confidential personal drive.
 *
 * The wallet resolves the Drive enclave by name (mirroring kyc.ts
 * resolveVerifier), inspects its RA-TLS certificate to pin the published image
 * digest AND read its management app id (OID 4.1), then connects the
 * @privasys/drive-sdk over the RA-TLS sealed transport (makeRaTlsFetch) with a
 * platform at+jwt, and runs the one-call setupPersonalDrive (ensure tenant +
 * fetch data-key grant from mgmt + provision the tenant MEK on the enclave).
 *
 * The user approves the Drive enclave on first connect (the shared
 * AttestationView, driven from the Drive tab) and re-approves if its
 * attestation changes, mirroring the ID-check verifier flow.
 */

import { DriveError, PrivasysDrive, type DriveNode, type Tenant } from '@privasys/drive-sdk';

import { getAttestationServerToken } from '@/services/app-attest';
import { demo, isDemo } from '@/services/demo/gate';
import { inspectAttestation, attestEnclave, type AttestationResult } from '@/services/attestation';
import { apiBasesForHost, appIdFromOids, OID_WORKLOAD_IMAGE_DIGEST } from '@/services/release-provenance';
import { approvalNeeded, obtainApproval, refusalFor } from '@/services/drive-key-approval';
import { audienceFor } from '@/services/platforms';
import { attestedDrive, cachedDriveToken, callWithDriveKey, callWithPlatformToken, rememberAttestedDrive, rememberDriveHost } from '@/services/platform-token';
import { useSettingsStore, type VerificationMode } from '@/stores/settings';
import { makeRaTlsFetch } from '../../modules/native-ratls/src/index';

// The management/control-plane base for Drive resolve + the data-key grant.
// Follows the build's platform (a production wallet bakes
// EXPO_PUBLIC_PLATFORM_API_URL = api.developer.privasys.org, where the prod
// `privasys-drive` app lives). EXPO_PUBLIC_DRIVE_PLATFORM_API_URL is an
// optional per-build override for pointing Drive at a different control plane.
const PLATFORM_API_BASE =
    process.env.EXPO_PUBLIC_DRIVE_PLATFORM_API_URL ??
    process.env.EXPO_PUBLIC_PLATFORM_API_URL ??
    'https://api.developer.test.privasys.org';

/** Store name of the Drive app to resolve. Prod build sets `privasys-drive`
 *  (eas.json); dev defaults to `drive`. */
const DRIVE_APP_NAME = process.env.EXPO_PUBLIC_DRIVE_APP ?? 'drive';

/** Fallback Drive coordinates, mirroring the identity-verifier pattern
 *  (kyc.ts resolveVerifier): used until the app resolves from the store,
 *  and whenever the resolve API is unreachable — the resolved hostname +
 *  attested digest win when available. Keep the digest pinned to the
 *  live test deployment's image (OID 4.2) so the fallback attests the
 *  current enclave: drive (d72eae3c), version 2, as the dev store resolved it on
 *  2026-12-06.
 *  Both overridable per build. */
const FALLBACK_DRIVE_ORIGIN =
    process.env.EXPO_PUBLIC_DRIVE_ORIGIN ?? 'drive.apps.test.privasys.org';
const FALLBACK_DRIVE_IMAGE_DIGEST =
    process.env.EXPO_PUBLIC_DRIVE_DIGEST ??
    'ba84ce9953eb6d3a4e71b52f0d3ac1fd7fe5a497988fac6366317afe74b69e73';

interface ResolvedDrive {
    origin: string;
    imageOid: string;
    imageDigest: string;
}

let resolved: ResolvedDrive | null = null;

/** Resolve the Drive enclave host + the published image digest to pin,
 *  falling back to the build defaults when the app is not yet in the
 *  store or the platform is unreachable (hardcoded + fallback, same as
 *  the identity verifier). Never returns null: the fallback pins the
 *  known-good deployment and attestation still gates the connection.
 *  The management app id is NOT taken from here — it is read off the
 *  attested RA-TLS leaf (OID 4.1) in setup(). */
/** Whether `host` is where the platform says Drive runs. A claim, not proof:
 *  attestDrive() is what proves it. */
export async function isDriveHost(host: string): Promise<boolean> {
    if (isDemo()) return false;
    return (await resolveDrive()).origin === host;
}

async function resolveDrive(force = false): Promise<ResolvedDrive> {
    if (resolved && !force) return resolved;
    try {
        const res = await fetch(
            `${PLATFORM_API_BASE}/api/v1/apps/by-name/${encodeURIComponent(DRIVE_APP_NAME)}/resolve`
        );
        if (res.ok) {
            const j = (await res.json()) as {
                hostname?: string;
                image_oid?: string;
                image_digest?: string;
            };
            if (j.hostname && j.image_digest) {
                resolved = {
                    origin: j.hostname,
                    imageOid: j.image_oid || OID_WORKLOAD_IMAGE_DIGEST,
                    imageDigest: j.image_digest.toLowerCase()
                };
                void rememberDriveHost(resolved.origin);
                return resolved;
            }
        }
    } catch {
        // fall through to the build fallback
    }
    resolved = {
        origin: FALLBACK_DRIVE_ORIGIN,
        imageOid: OID_WORKLOAD_IMAGE_DIGEST,
        imageDigest: FALLBACK_DRIVE_IMAGE_DIGEST.toLowerCase()
    };
    void rememberDriveHost(resolved.origin);
    return resolved;
}

/** The attested Drive enclave, for the approval screen (before connecting). */
export interface DriveAttestation {
    origin: string;
    displayName: string;
    /** Full attestation to render in the shared AttestationView. */
    attestation: AttestationResult;
    /** Management app id (OID 4.1) the data-key grant is keyed by. */
    appId: string;
    /** Verification mode actually used. */
    mode: VerificationMode;
    /** True when a fresh nonce + TLS channel binder were folded in. */
    challenged: boolean;
}

const DRIVE_DISPLAY = 'Privasys Drive';

// The verified attestation from the most recent attestDrive() this session, so
// setup() (the connect) reuses it instead of attesting the enclave a second time.
let lastAttest: { origin: string; appId: string } | null = null;

/**
 * Resolve + inspect + attest the Drive enclave and return the result for the
 * approval screen, WITHOUT connecting. Pins the published image digest (OID
 * 4.2) and verifies through the attestation service in the user's mode (or a
 * forced `challenge` when they tap "Challenge this enclave"). Throws on a
 * missing/mismatched digest or a failed verification.
 *
 * The app id (OID 4.1) decides whose key the host gets, so it and the digest
 * are read from what was VERIFIED. The inspection before it is another
 * connection that verifies no quote: it only tells a stale published digest
 * early, and fills in the screen.
 */
export async function attestDrive(forceMode?: VerificationMode): Promise<DriveAttestation> {
    if (isDemo()) return demo().attestDrive(forceMode);
    let d = await resolveDrive();
    let inspected = await inspectAttestation(d.origin);
    const isPublishedBuild = (a: AttestationResult) =>
        !!d.imageDigest && a.custom_oids?.find((o) => o.oid === d.imageOid)?.value_hex?.toLowerCase() === d.imageDigest;
    if (!isPublishedBuild(inspected)) {
        // The published digest is cached for the app session, so a Drive
        // upgrade while the wallet stays open leaves us comparing against
        // the PREVIOUS build — a mismatch that looks like a compromised
        // enclave but is only a stale cache. Re-resolve once and look again,
        // at the host that answer names, before refusing.
        d = await resolveDrive(true);
        inspected = await inspectAttestation(d.origin);
        if (!isPublishedBuild(inspected)) {
            throw new Error('Drive enclave image digest does not match the published build');
        }
    }

    const asToken = await getAttestationServerToken();
    const mode = forceMode ?? useSettingsStore.getState().verificationMode;
    const outcome = await attestEnclave(d.origin, {
        tee: inspected.tee_type ?? 'tdx',
        mode,
        attestationServerToken: asToken
    });
    if (outcome.status !== 'verified' || !outcome.result) {
        throw new Error(
            `Drive enclave attestation ${outcome.status}${outcome.message ? `: ${outcome.message}` : ''}`
        );
    }

    // From the verified result alone, never the merge below: a result with no
    // extensions leaves them out, and the merge would keep the inspected ones.
    if (!isPublishedBuild(outcome.result)) {
        throw new Error('The verified Drive enclave is not the published build');
    }
    const appId = appIdFromOids(outcome.result.custom_oids);
    if (!appId) throw new Error('The verified Drive enclave names no app id (OID 4.1)');

    // Rich display fields (cert, extensions) from inspect; authoritative
    // measurements and validity from the verified result.
    const attestation: AttestationResult = { ...inspected, ...outcome.result };
    lastAttest = { origin: d.origin, appId };
    await rememberAttestedDrive(d.origin, appId);
    return {
        origin: d.origin,
        displayName: DRIVE_DISPLAY,
        attestation,
        appId,
        mode: outcome.mode,
        challenged: outcome.challenged
    };
}

/** A connected drive + the caller's personal tenant, cached for the session. */
export interface DriveSession {
    drive: PrivasysDrive;
    tenant: Tenant;
    origin: string;
    /** The app id attested at `origin`: whose key its calls carry. */
    appId: string;
}

const NO_KEY = 'no key for Drive on this phone yet';

/**
 * `fetch` for the Drive attested at `host` as `appId`, with that Drive's key
 * as it is at each request: one Drive refuses is replaced (callWithDriveKey),
 * so nothing that holds this has to be made again.
 */
export function driveFetchAt(host: string, appId: string, interactive: boolean): typeof fetch {
    // Attested when the wallet connected; pinned on each connection since, so
    // another app that answers at this name is sent nothing.
    const raFetch = makeRaTlsFetch({ enclaveHost: host, appId });
    return (async (input: string, init?: RequestInit) => {
        if (new URL(input).hostname !== host) throw new Error("Drive's key goes to Drive alone");
        const called = await callWithDriveKey(
            appId,
            (token) =>
                raFetch(input, {
                    ...init,
                    headers: { ...(init?.headers as Record<string, string> | undefined), Authorization: `Bearer ${token}` },
                }),
            { interactive },
        );
        if (!called) throw new Error(NO_KEY);
        return called.res;
    }) as typeof fetch;
}

function connectAt(host: string, appId: string, interactive: boolean): PrivasysDrive {
    // The SDK's own token is not used: each request gets the current key.
    return PrivasysDrive.connect({ baseUrl: `https://${host}`, token: '', fetch: driveFetchAt(host, appId, interactive) });
}

/** The session for a caller who may, or may not, ask the holder for Face ID. */
function sessionFor(s: DriveSession | null, interactive: boolean): DriveSession | null {
    return s && { ...s, drive: connectAt(s.origin, s.appId, interactive) };
}

let session: DriveSession | null = null;
let inflight: { run: Promise<DriveSession | null>; interactive: boolean } | null = null;

/**
 * Connect + set up the caller's personal drive, once per session. Idempotent:
 * returns the cached session on subsequent calls. Involves a platform-token
 * mint (may require a wallet sign-in) + RA-TLS + the mgmt data-key grant, so
 * call it from a user-initiated flow. Returns null when Drive is unavailable.
 *
 * With `interactive: false` nothing is asked of the holder, neither Face ID nor
 * an approval: it throws unless the wallet has the keys it needs.
 */
export async function ensureDrive({ interactive = true }: { interactive?: boolean } = {}): Promise<DriveSession | null> {
    // The demo has no Drive to connect to; every Drive call a screen makes is
    // answered by its own switch point instead.
    if (isDemo()) return null;
    if (session) return sessionFor(session, interactive);
    if (inflight) {
        if (!interactive || inflight.interactive) return sessionFor(await inflight.run, interactive);
        // A quiet connection is under way and may stop for want of a key. The
        // holder's own act does not stop there with it.
        await inflight.run.catch(() => null);
        return ensureDrive({ interactive });
    }
    const run = setup(interactive).finally(() => {
        inflight = null;
    });
    inflight = { run, interactive };
    return run;
}

/** The current connected drive session, if setup already ran this session. It
 *  never asks for Face ID. */
export function currentDrive(): DriveSession | null {
    return sessionFor(session, false);
}

async function setup(interactive: boolean): Promise<DriveSession | null> {
    const known = interactive ? null : await attestedDrive();
    if (!interactive && !(known && (await cachedDriveToken(known.appId)))) throw new Error(NO_KEY);
    const d = await resolveDrive();

    // Attestation is the gate. Reuse the result from a recent attestDrive()
    // (the Drive tab's approval screen ran it, so the user has just approved);
    // otherwise attest now, so any non-UI caller is still fully verified before
    // the user's confidential data flows over the transport. The RA-TLS data
    // plane additionally re-checks the deterministic report_data binding on
    // every request, so a swapped certificate never goes unnoticed.
    const appId =
        lastAttest && lastAttest.origin === d.origin
            ? lastAttest.appId
            : (await attestDrive()).appId;

    // Drive's own key: Drive knows the holder by the identifier its sign-in
    // gives (per-app subjects), and the control plane by the account.
    const drive = connectAt(d.origin, appId, interactive);
    const { tenant } = await setupDriveAt(drive, PLATFORM_API_BASE, appId, interactive);

    session = { drive, tenant, origin: d.origin, appId };
    return session;
}

/** A share request as the drive stores it: sub + scope + status only —
 *  the presented attributes live in the wallet's referential (§7.6). */
export interface RemoteShareRequest {
    id: string;
    node_id: string;
    node_name: string;
    requester_sub: string;
    scope: string[];
    status: 'pending' | 'approved' | 'denied';
    created_at: string;
    /**
     * What the requester presented, kept by Drive only while the request is
     * undecided (at most 7 days). The push normally brings it first; this is
     * how a request whose push never arrived still shows who is asking.
     */
    attributes?: Record<string, string>;
}

/**
 * List the access requests on the user's personal drive, straight from
 * the enclave. This is the requests screen's source of truth: a push
 * whose sealed payload never arrived (older wallet, key registered
 * after send) still shows up here — just without attributes until the
 * referential knows the sub.
 */
export async function listShareRequests(
    { interactive = true }: { interactive?: boolean } = {},
): Promise<{ tenantId: string; requests: RemoteShareRequest[] }> {
    if (isDemo()) return demo().listShareRequests();
    const s = await ensureDrive({ interactive });
    if (!s) throw new Error('Drive is unavailable');
    const res = await driveFetchAt(s.origin, s.appId, interactive)(
        `https://${s.origin}/v1/tenants/${encodeURIComponent(s.tenant.id)}/link-requests`
    );
    if (!res.ok) {
        throw new Error(`list requests failed (${res.status})`);
    }
    const j = (await res.json()) as { requests?: RemoteShareRequest[] };
    return { tenantId: s.tenant.id, requests: j.requests ?? [] };
}

/**
 * Approve or deny a restricted-link access request on the user's drive.
 * Runs over the attested RA-TLS transport with the platform bearer (the
 * owner's sub is what authorises the decision on the enclave).
 */
export async function decideShareRequest(
    tenantId: string,
    requestId: string,
    decision: 'approve' | 'deny'
): Promise<void> {
    const s = await ensureDrive();
    if (!s) throw new Error('Drive is unavailable');
    const res = await driveFetchAt(s.origin, s.appId, true)(
        `https://${s.origin}/v1/tenants/${encodeURIComponent(tenantId)}/link-requests/${encodeURIComponent(requestId)}/${decision}`,
        { method: 'POST' }
    );
    if (!res.ok) {
        const body = await res.text().catch(() => '');
        throw new Error(`decision failed (${res.status})${body ? `: ${body.slice(0, 200)}` : ''}`);
    }
}

/**
 * Approve a Drive service's current measurement for the holder's own
 * vault-held tenant key, on ANY Drive instance (not only the wallet's own
 * Drive): the same login-time setup the wallet runs for its Drive — ensure
 * the personal tenant, mint a data-key grant from the control plane the app
 * lives on, re-arm the key on the enclave. A Drive whose image or host
 * rolled answers every request with 409 `vault_key_stale` until the data
 * owner does this; a capability grant for that Drive (an app asking for a
 * folder) hits it too, and the holder approving that grant is the owner.
 *
 * The app's control plane is probed the way app resolution is (an app exists
 * on exactly one of them, and a production wallet is routinely shown dev
 * apps); the first plane that mints the grant wins. `host` must already be
 * attested by the caller: this sends the holder's bearer to it.
 */
export async function rearmTenantKeyAt(args: {
    host: string;
    appId: string;
    appHost?: string;
}): Promise<{ status: string; handle: string }> {
    const drive = connectAt(args.host, args.appId, true);
    let lastErr: unknown = new Error('no control plane knows this app');
    for (const mgmtBaseUrl of apiBasesForHost(args.appHost ?? args.host)) {
        try {
            const { key } = await setupDriveAt(drive, mgmtBaseUrl, args.appId);
            return key;
        } catch (e) {
            lastErr = e;
        }
    }
    throw lastErr instanceof Error ? lastErr : new Error(String(lastErr));
}

/**
 * The login setup, split so each leg carries the right key: the personal
 * tenant and its key on the Drive enclave with Drive's own key (`drive` sends
 * it), the data-key grant from the control plane with the
 * platform key, which names the account the vault key belongs to. The SDK's
 * one-call setupPersonalDrive would send Drive's key to the control plane.
 */
async function setupDriveAt(
    drive: PrivasysDrive,
    mgmtBaseUrl: string,
    appId: string,
    interactive = true,
): Promise<{ tenant: Tenant; key: { status: string; handle: string } }> {
    const tenant = await drive.ensurePersonalTenant();
    // A token whose session was ended elsewhere is replaced (platform-token).
    const called = await callWithPlatformToken(
        (token) =>
            fetch(`${mgmtBaseUrl.replace(/\/$/, '')}/api/v1/apps/${encodeURIComponent(appId)}/data-keys/grant`, {
                method: 'POST',
                headers: { Authorization: `Bearer ${token}` },
            }),
        { interactive, target: mgmtBaseUrl },
    );
    if (!called) throw new Error('data-key grant: no platform token');
    const { res } = called;
    if (!res.ok) {
        throw new Error(`data-key grant failed (${res.status}): ${(await res.text()).slice(0, 200)}`);
    }
    const bundle = (await res.json()) as {
        grant?: string;
        handle_hint?: string;
        attestation_token?: string;
        constellation?: { endpoints: string[]; mrenclave: string; attestation_server: string; threshold: number };
    };
    const request = {
        grant: bundle.grant,
        handle: bundle.handle_hint,
        attestation_token: bundle.attestation_token,
        constellation: bundle.constellation,
    };
    let key: { status: string; handle: string };
    try {
        key = await drive.provisionTenantKey(request);
    } catch (e) {
        // The key's rules do not yet let this Drive's build open it. Only the
        // holder can add it: the wallet asks privasys.id for that approval and
        // gives Drive the approval alone (services/drive-key-approval).
        const approval = e instanceof DriveError ? approvalNeeded(e.status, e.message) : null;
        if (!approval || !interactive) throw e;
        const refused = refusalFor(approval, appId, await audienceFor(mgmtBaseUrl));
        if (refused) throw new Error(`Drive asked for an approval the wallet will not request: ${refused}`);
        const approvalToken = await obtainApproval(approval, mgmtBaseUrl);
        // The same request again, with the approval: the SDK sends it as given.
        key = await drive.provisionTenantKey({ ...request, approval_token: approvalToken } as typeof request);
    }
    return { tenant, key };
}

/** Drop the cached drive session (e.g. on sign-out). */
export function clearDrive(): void {
    session = null;
    lastAttest = null;
}

export type { DriveNode, Tenant };
