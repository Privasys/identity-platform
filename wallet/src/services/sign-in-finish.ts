// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * The end of a sign-in: from the finished passkey ceremony to the browser
 * holding its session, and what the wallet keeps of it.
 *
 * One function, finishSignIn, used by every path that relays a sign-in: a
 * new credential, an existing one, and either of those resumed once the
 * holder has added what the app asked for. What differs between them is a
 * parameter, never a copy.
 */

import { relaySessionToken } from '@/services/broker';
import { mintReachHandle } from '@/services/notified-sign-in';
import { deviceLabel } from '@/services/devices';
import type { SessionRelayBinding } from '@/services/fido2';
import { isIdpHost, isRpHost } from '@/services/idp-host';
import { identitySealPub } from '@/services/notify-seal';
import { registerPushTokenWithIdp } from '@/services/push-registration';
import { getPushToken } from '@/services/push-token';
import { appIdFromOids } from '@/services/release-provenance';
import { assuranceFor, undeliveredEssentials } from '@/services/sign-in-attributes';
import { patchSessionAttributesFirst, resolveRequestedAttributes } from '@/services/sign-in-disclosure';
import type { QRPayload, SealedExtraApp } from '@/services/sign-in-payload';
import { trustAfterSignIn } from '@/services/trust-after-sign-in';
import { ensureWia } from '@/services/wia';
import { ATTRIBUTE_MAP } from '@/services/attributes';
import { useAuthStore } from '@/stores/auth';
import { useProfileStore } from '@/stores/profile';
import {
    serviceKeyFor,
    useServiceSessionsStore,
    type AttestationTrace,
    type SessionTrace,
    type SharedAttributeTrace,
} from '@/stores/service-sessions';
import { useSessionsStore } from '@/stores/sessions';
import { hasGpu } from '@/services/gpu-evidence';
import { useTrustedAppsStore } from '@/stores/trusted-apps';
import * as NativeKeys from '../../modules/native-keys/src/index';
import type { AttestationResult } from '../../modules/native-ratls/src/NativeRaTls.types';

/**
 * Make sure this device holds a current Wallet Instance Attestation.
 *
 * The WIA is what later proves, per request, that a call to an app came
 * from the wallet app itself: the free_for:["wallet"] API-fee exemption
 * (see services/wallet-call.ts). Signing in is the right moment to enrol
 * or refresh it: enrolment needs a hardware-key signature, and here it
 * rides the biometric grace window the ceremony just opened, so the holder
 * sees no extra prompt. Fire-and-forget: without a WIA the wallet's calls
 * still work, they are simply charged like any other caller.
 *
 * This does NOT mark the browser session as wallet-class. A session the
 * wallet approved is an ordinary paying caller; only calls the wallet makes
 * itself are exempt.
 */
export function warmWalletAttestation(): void {
    void ensureWia().catch(() => undefined);
}

/** Upper bound on how long the relay waits for the voucher upload: a
 *  slow network must not hold the sign-in hostage, and the browser's
 *  own voucher window covers an upload that lands a little later. */
export const VOUCHER_BEFORE_RELAY_MS = 8_000;

/** Wait for a voucher upload, but never longer than VOUCHER_BEFORE_RELAY_MS. */
export function withinVoucherWait(upload: Promise<void>): Promise<void> {
    return Promise.race([
        upload,
        new Promise<void>((resolve) => setTimeout(resolve, VOUCHER_BEFORE_RELAY_MS)),
    ]);
}

/**
 * The expiry handed to the sessions store, as an epoch-ms in the future.
 * The enclave returns milliseconds; a zero, missing or seconds value would
 * make Home show the session as already expired and drop it, so those read
 * as seconds where they plausibly are, and otherwise as a five-minute window
 * so the holder still sees the session card.
 */
export function sanitizeRelayExpiresAt(raw: unknown, now: number = Date.now()): number {
    const fallbackMs = now + 5 * 60 * 1000;
    if (typeof raw !== 'number' || !Number.isFinite(raw)) return fallbackMs;
    // Below 1e12 the value cannot be a sane epoch-ms, so it is seconds.
    const asMs = raw < 1e12 ? raw * 1000 : raw;
    if (asMs <= now + 1000) return fallbackMs;
    return asMs;
}

/** The key a sign-in's trust row lives under: the entity attested at the
 *  start of the flow, the app host in session-relay mode and otherwise the
 *  RP. `payload.origin` is the FIDO2 ceremony host (the IdP), shared by
 *  every adopter, so it is never the key. */
export function trustKeyFor(payload: QRPayload): string {
    return payload.mode === 'session-relay' && payload.appHost ? payload.appHost : payload.rpId;
}

/** Snapshot of one verified enclave attestation for the session trace. */
export function attestationTraceFrom(host: string, att: AttestationResult): AttestationTrace {
    return {
        host,
        teeType:
            att.tee_type === 'sgx' || att.tee_type === 'tdx' ||
            att.tee_type === 'sev-snp' || att.tee_type === 'nvidia-gpu'
                ? att.tee_type
                : 'none',
        mrenclave: att.mrenclave,
        mrtd: att.mrtd,
        codeHash: att.workload_code_hash,
        configRoot: att.workload_config_merkle_root,
        imageRef: att.workload_image_ref,
        quoteStatus: att.quote_verification_status,
        appId: appIdFromOids(att.custom_oids),
        verifiedAt: Date.now(),
    };
}

/** Record one completed authentication ceremony as a per-app session trace
 *  (the audit trail Home and Service Details render). Returns the trace id so
 *  multi-app ceremonies can attach companion-enclave attestations. */
export function recordCeremonyTrace(
    payload: QRPayload,
    opts: {
        channel: 'qr' | 'push';
        attestation?: AttestationResult | null;
        /** Attribute values as actually sent (gov attrs are disclosure tokens). */
        sharedValues?: Record<string, string>;
        /** The consent-approved set (null when no consent gate ran). */
        approved?: Set<string> | null;
        relay?: { sessionId: string; expiresAt: number };
    },
): string {
    const requested = (payload.requestedAttributes ?? []).filter(
        (k) => k !== 'sub' && ATTRIBUTE_MAP[k],
    );
    const shared: SharedAttributeTrace[] = [];
    for (const key of Object.keys(opts.sharedValues ?? {})) {
        if (key === 'sub') continue; // the sign-in itself, never listed
        const gov = assuranceFor(key, payload.attributeRequirements) === 'gov';
        // Gov attributes leave as enclave-signed proofs: never snapshot the
        // token (or the raw value); the marker is the honest record.
        shared.push(gov ? { key, gov: true } : { key, value: opts.sharedValues![key] });
    }
    const sharedKeys = new Set(shared.map((s) => s.key));
    const denied = opts.approved
        ? requested.filter((k) => !opts.approved!.has(k) && !sharedKeys.has(k))
        : [];
    const kind: SessionTrace['kind'] = payload.requestedBy
        ? 'device-auth'
        : payload.mode === 'session-relay' || payload.mode === 'voucher-only'
            ? 'relayed'
            : opts.attestation
                ? 'enclave'
                : 'sign-in';
    const att = opts.attestation
        ? [attestationTraceFrom(payload.appHost ?? payload.rpId, opts.attestation)]
        : undefined;
    return useServiceSessionsStore.getState().record({
        serviceKey: serviceKeyFor(payload),
        displayName: payload.appName,
        kind,
        // An OIDC client_id means the sign-in was brokered by our IdP; a bare
        // privasys.id RP likewise. Everything else is a plain passkey RP.
        identity:
            payload.clientId || payload.rpId.includes('privasys.id') ? 'privasys-id' : 'passkey',
        clientId: payload.clientId,
        rpId: payload.rpId,
        origin: payload.origin,
        appHost: payload.appHost,
        channel: opts.channel,
        requestedBy: payload.requestedBy,
        startedAt: Date.now(),
        expiresAt: opts.relay?.expiresAt,
        oneShot: kind === 'device-auth' || undefined,
        requestedAttributes: requested.length > 0 ? requested : undefined,
        sharedAttributes: shared.length > 0 ? shared : undefined,
        deniedAttributes: denied.length > 0 ? denied : undefined,
        attestations: att,
        sessionId: opts.relay?.sessionId,
    });
}

/**
 * Record the companion enclaves sealed in this ceremony, once the sign-in
 * has reached the browser: a voucher-only trusted-app row for each, and
 * their attestations on the primary trace. One ceremony is one trace: they
 * attach to it rather than fabricating a second "session" the holder never
 * separately approved. Separate from issuing, because on the path through
 * attribute acquisition the vouchers are signed before the holder has
 * finished, and nothing may be saved for a sign-in that is then abandoned.
 */
export function recordExtraApps(payload: QRPayload, ceremonyTraceId: string | undefined, sealed: SealedExtraApp[]): void {
    for (const { host, att } of sealed) {
        useTrustedAppsStore.getState().addOrUpdate({
            rpId: host,
            origin: host,
            appName: useTrustedAppsStore.getState().getApp(host)?.appName,
            mrenclave: att.mrenclave,
            mrtd: att.mrtd,
            rtmr1: att.rtmr1,
            rtmr2: att.rtmr2,
            codeHash: att.workload_code_hash,
            configRoot: att.workload_config_merkle_root,
            teeType: att.tee_type || 'sgx',
            lastVerified: Math.floor(Date.now() / 1000),
            credentialId: '', // voucher-only trust row (no passkey on this host)
        });
        if (ceremonyTraceId) {
            useServiceSessionsStore.getState().attachAttestation(ceremonyTraceId, attestationTraceFrom(host, att));
        }
    }
}

/** A credential a registration produced, saved once the relay succeeds. */
export interface NewCredential {
    credentialId: string;
    keyAlias: string;
    userHandle?: string;
    userName?: string;
    serverRpId?: string;
}

/**
 * Persist a new credential and its trusted-app row after a successful relay.
 * The trust row is stored under trustKeyFor(payload), with the attestation
 * the ceremony ran against, or as a non-enclave row when there was none.
 */
export function persistCredentialAndTrust(
    payload: QRPayload,
    credential: NewCredential,
    attestation: AttestationResult | null,
    name: string | undefined,
): void {
    const { credentialId, keyAlias, userHandle = '', userName = '', serverRpId } = credential;
    useAuthStore.getState().addCredential({
        credentialId,
        rpId: payload.rpId,
        origin: payload.origin,
        keyAlias,
        userHandle,
        userName,
        registeredAt: Math.floor(Date.now() / 1000),
        serverRpId,
    });

    const trustKey = trustKeyFor(payload);
    const addTrustedApp = useTrustedAppsStore.getState().addOrUpdate;
    if (attestation) {
        addTrustedApp({
            rpId: trustKey,
            origin: trustKey,
            appName: name,
            mrenclave: attestation.mrenclave,
            mrtd: attestation.mrtd,
            rtmr1: attestation.rtmr1,
            rtmr2: attestation.rtmr2,
            codeHash: attestation.workload_code_hash,
            configRoot: attestation.workload_config_merkle_root,
            teeType: attestation.tee_type || 'sgx',
            gpu: hasGpu(attestation),
            lastVerified: Math.floor(Date.now() / 1000),
            credentialId,
        });
    } else {
        addTrustedApp({
            rpId: trustKey,
            origin: trustKey,
            appName: name,
            teeType: 'none',
            lastVerified: Math.floor(Date.now() / 1000),
            credentialId,
        });
    }
}

/**
 * Retire a credential a re-registration replaced: the second phase of the
 * two-phase swap, run only once the replacement is registered and persisted.
 * Its hardware key is deleted only if no other credential references the
 * alias, including the canonical privasys.id slot, which lives outside
 * credentials[] and may share an older fixed alias: deleting a key it still
 * uses would brick that credential.
 */
async function retireReplacedCredential(
    replace: { credentialId: string; keyAlias: string },
    replacement: NewCredential,
): Promise<void> {
    if (replace.credentialId === replacement.credentialId) return;
    useAuthStore.getState().removeCredential(replace.credentialId);
    const authState = useAuthStore.getState();
    const aliasStillUsed =
        authState.credentials.some((c) => c.keyAlias === replace.keyAlias) ||
        authState.privasysId?.keyAlias === replace.keyAlias;
    if (!aliasStillUsed && replace.keyAlias !== replacement.keyAlias) {
        try {
            await NativeKeys.deleteKey(replace.keyAlias);
        } catch (e: any) {
            console.warn('[CONNECT] superseded key cleanup failed:', e?.message);
        }
    }
}

/** What a finished passkey ceremony hands to the relay. */
export interface SignInCeremonyResult {
    sessionToken: string;
    /** The host the ceremony ran at, whose session that is. */
    host: string;
    /** The relying party the passkey signed for. */
    rpId: string;
    /** The IdP's id for this identity, for its push target's sealing key. */
    userId?: string;
    /** The subject this site knows the holder by. */
    subject?: string;
    /** The sealed binding the ceremony produced, relayed with the token:
     *  without it the browser gets a token but no sealed channel. */
    sessionRelay?: SessionRelayBinding;
}

/**
 * What a relayed sign-in does to the trusted-apps store.
 *
 * - `persist`: a registration. The new credential and a fresh trust row are
 *   saved; `replace` is the credential it supersedes, retired afterwards.
 * - `refresh`: an existing credential. The row for the app, if there is one,
 *   records what was attested in this flow (see trustAfterSignIn): only what
 *   the attestation service `verified`, and only for the `target` it was
 *   checked on.
 */
export type SignInTrust =
    | { kind: 'persist'; credential: NewCredential; replace?: { credentialId: string; keyAlias: string } }
    | { kind: 'refresh'; attested: AttestationResult | null; verified: boolean; target: string | null };

/** What the page hears after a sign-in at privasys.id. */
export const SIGNED_IN = 'done';

/** How privasys.id's wallet sessions begin. */
const IDP_SESSION_PREFIX = 'pws_';

/**
 * The session the page is given: the one of a host with passkeys of its own.
 * After a sign-in at privasys.id the page gets its tokens from privasys.id, and
 * only has to hear that the sign-in is done.
 */
export function sessionForBrowser(c: Pick<SignInCeremonyResult, 'sessionToken' | 'host' | 'rpId'>): string {
    const own =
        isRpHost(c.host, c.rpId) && !isIdpHost(c.host) && !isIdpHost(c.rpId) &&
        !c.sessionToken.includes(IDP_SESSION_PREFIX);
    return own ? c.sessionToken : SIGNED_IN;
}

export interface SignInFinish {
    payload: QRPayload;
    ceremony: SignInCeremonyResult;
    channel: 'qr' | 'push';
    /** The attestation the ceremony ran against (null for a non-enclave RP). */
    attestation: AttestationResult | null;
    /** The consent-approved set gating every disclosure. */
    approved: Set<string> | null;
    /** The presence selfie captured in this flow, if any. */
    selfie: string | null;
    pushToken: string | null;
    /** The primary enclave's voucher upload, which goes up before the relay. */
    voucher: () => Promise<void>;
    /** The companion enclaves' vouchers, recorded once the relay is done. */
    extraApps: () => Promise<SealedExtraApp[]>;
    /** The spend consent, recorded only once the relay has succeeded. */
    grantSpend: () => void;
    trust: SignInTrust;
    /** The store's name for the attested app, when it was looked up. */
    storeName?: string;
    /** Biometric grace to open once the sign-in is done, in seconds. */
    graceSec: number;
    /** Called as the relay starts, to show it. */
    onRelaying: () => void;
}

export type SignInFinishOutcome =
    | { relayed: true; attributes: Record<string, string> | undefined }
    | { relayed: false; undelivered: string[] };

/**
 * Relay a finished ceremony to the browser and keep the wallet's record of it.
 *
 * In order: resolve the approved attributes (from the profile as it is now:
 * the holder may have just added what was missing); refuse to relay without
 * every essential one; the voucher; the attribute patch; the relay; then,
 * only once the browser has its session, the credential and trust rows, the
 * push target, the live session on Home, the trace, the companion enclaves,
 * the spend consent and the biometric grace. Throws when the relay fails, so
 * nothing is kept for a sign-in the browser never received.
 */
export async function finishSignIn(input: SignInFinish): Promise<SignInFinishOutcome> {
    const { payload, ceremony, trust } = input;
    // A sign-in begun as the wallet starts can be ahead of the push token.
    const pushToken = input.pushToken ?? getPushToken();
    input.onRelaying();

    const attributes = await resolveRequestedAttributes(
        payload,
        useProfileStore.getState().profile,
        input.approved,
        input.selfie,
        ceremony.subject,
    );
    const undelivered = undeliveredEssentials(payload, attributes);
    if (undelivered.length > 0) {
        console.warn(`[CONNECT] not relaying: essential attributes not shared: ${undelivered.join(', ')}`);
        return { relayed: false, undelivered };
    }

    // The silent-rebind voucher goes up BEFORE the browser learns the
    // ceremony is done: the SDK establishes the app's sealed session from it
    // (the only bootstrap that carries the holder's identity), so relaying
    // first would leave the browser waiting on an upload that has not
    // started. Also keeps the extra hardware signature inside the keystore's
    // biometric grace where supported.
    await withinVoucherWait(input.voucher());

    // Device-flow attribute delivery, ahead of the relay.
    await patchSessionAttributesFirst(payload, attributes, ceremony.subject);

    // privasys.id's handle for this identity and site, which lets the browser
    // reach every phone of the identity next time. Asked for only with a
    // session that is privasys.id's own: an app's own session (what
    // sessionForBrowser hands the page as it is) never goes to privasys.id.
    const browserSession = sessionForBrowser(ceremony);
    const idpSession = !!ceremony.sessionToken && browserSession !== ceremony.sessionToken;
    const reachHandle = idpSession ? await mintReachHandle(ceremony.sessionToken, payload.sessionId) : null;
    await relaySessionToken(
        payload.brokerUrl,
        payload.sessionId,
        browserSession,
        pushToken,
        attributes,
        ceremony.sessionRelay,
        await deviceLabel(),
        reachHandle,
    );
    warmWalletAttestation();

    // The relay succeeded: only now is anything kept. An app's own row is named
    // for the app: several apps can share the service that signs in to them.
    const name = input.storeName ?? (payload.mode === 'session-relay' ? undefined : payload.appName);
    if (trust.kind === 'persist') {
        persistCredentialAndTrust(payload, trust.credential, input.attestation, name);
        if (trust.replace) await retireReplacedCredential(trust.replace, trust.credential);
    }

    // This identity's push target, so vault approvals and app notifications
    // for it reach this phone. The IdP learns no linkage it does not already
    // have (it sees each pairwise sub independently). Best-effort.
    if (pushToken && ceremony.sessionToken && ceremony.userId) {
        registerPushTokenWithIdp(ceremony.sessionToken, pushToken, identitySealPub(ceremony.userId), ceremony.userId).catch((e) =>
            console.warn('[CONNECT] push-token registration (pairwise) failed', e),
        );
    }
    else if (!pushToken) console.warn('[CONNECT] no push token: this identity gets no push target, so its notifications cannot reach this phone');

    const trustKey = trustKeyFor(payload);
    if (trust.kind === 'refresh') {
        // What was just attested is what the holder now trusts: either it
        // matched the record, or they approved the change on the way here.
        // The app name is the friendliest label in flight, since federated
        // RPs share one row.
        const trustedApps = useTrustedAppsStore.getState();
        const existingTrust = trustedApps.getApp(trustKey);
        if (existingTrust) {
            trustedApps.addOrUpdate(
                trustAfterSignIn(existingTrust, {
                    attested: trust.attested,
                    verified: trust.verified,
                    sameHost: trust.target === trustKey,
                    appName: name,
                    nowSeconds: Math.floor(Date.now() / 1000),
                }),
            );
        }
    }

    // The live sealed session on Home, until the enclave-side binding expires.
    let relayInfo: { sessionId: string; expiresAt: number } | undefined;
    if (ceremony.sessionRelay) {
        const safeExpiresAt = sanitizeRelayExpiresAt(ceremony.sessionRelay.expiresAt);
        console.log(
            `[CONNECT] registering relay session on Home: sessionId=${ceremony.sessionRelay.sessionId.substring(0, 8)}... rawExpiresAt=${ceremony.sessionRelay.expiresAt} safeExpiresAt=${safeExpiresAt} (in ${Math.round((safeExpiresAt - Date.now()) / 1000)}s)`
        );
        relayInfo = { sessionId: ceremony.sessionRelay.sessionId, expiresAt: safeExpiresAt };
        useSessionsStore.getState().add({
            sessionId: ceremony.sessionRelay.sessionId,
            // Under the trust key, so the session shares a card with the
            // app's trusted-app row.
            rpId: trustKey,
            origin: payload.origin,
            appName: name ?? useTrustedAppsStore.getState().getApp(trustKey)?.appName,
            expiresAt: safeExpiresAt,
            startedAt: Date.now(),
        });
    } else if (trust.kind === 'persist') {
        console.warn('[CONNECT] registration result has no sessionRelay binding — Home tab will not show this session');
    }

    // Audit trail: one trace per ceremony, keyed by the APP (client),
    // carrying what was requested and shared and the verified attestation.
    const traceId = recordCeremonyTrace(payload, {
        channel: input.channel,
        attestation: input.attestation,
        sharedValues: attributes,
        approved: input.approved,
        relay: relayInfo,
    });

    // Multi-app attestation: the companion enclaves sealed in the same
    // ceremony, attached to its trace once their vouchers are in.
    void input.extraApps().then((sealed) => recordExtraApps(payload, traceId, sealed));

    // The spend consent, now that the sign-in has reached the browser.
    input.grantSpend();

    // Biometric grace (skips the push confirmation for the next sign-ins).
    if (input.graceSec > 0) useAuthStore.getState().setUnlocked(input.graceSec * 1000);

    return { relayed: true, attributes };
}
