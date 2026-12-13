// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Wallet Instance Attestation (WIA).
 *
 * Proves to the IdP (as wallet provider) that the wallet's hardware holder key
 * lives in genuine hardware inside our genuine app, and caches the short-lived
 * WIA JWT the IdP returns (cnf.jwk = holder key). The verifier enclave requires
 * a valid WIA before it will run a (free) identity verification, so free KYC is
 * wallet-only by construction. See attribute-billing-plan §3.
 *
 * Enrolment is LAZY, never at cold start: proving possession signs the fresh
 * challenge with the biometric-gated holder key, so it must happen inside a flow
 * where the user already expects Face ID / fingerprint (the KYC verification).
 * Attaching the cached WIA to a request, by contrast, never prompts.
 */

import Constants from 'expo-constants';
import { Platform } from 'react-native';

import { useAuthStore } from '@/stores/auth';
import { base64urlToBytes } from '@/utils/encoding';
import * as SecureStore from '@/utils/storage';

import * as AppAttest from '../../modules/app-attest/src/index';
import { holderKeyProtection } from './biometrics';
import * as NativeKeys from '../../modules/native-keys/src/index';
import { ensurePrivasysSession } from './privasys-id';
import { makeWiaKey, signWithWiaKey, wiaKeyExists, wiaKeyId, wiaKeyIsAttested, wiaPublicKey } from './wia-key';

const IDP_BASE_URL = process.env['EXPO_PUBLIC_IDP_URL'] || 'https://privasys.id';

/** Sealed cache of the current WIA. */
const WIA_STORE_KEY = 'privasys.wia';

/** Re-enrol this long before expiry so a request never rides an about-to-expire WIA. */
const REFRESH_SKEW_MS = 60 * 60 * 1000; // 1h

interface StoredWia {
    jwt: string;
    expiresAt: number; // unix ms
    /** The WIA key its cnf names. A WIA kept before the key split has none, and is not used. */
    keyId?: string;
}

/** The signed-in identity's WIA key id, or null with no identity. */
function currentKeyId(): string | null {
    const userId = useAuthStore.getState().privasysId?.userId;
    return userId ? wiaKeyId(userId) : null;
}

let inflight: Promise<string | null> | null = null;

/**
 * Why the last enrolment attempt failed, or null if none has.
 *
 * Enrolment is best-effort and swallows its error, which is right for the
 * endpoints that work without a WIA. It is wrong for the endpoints that do not:
 * they used to upload a large body and receive a connection reset, because the
 * runtime's gate refuses an unexempt call before draining the request. Keeping
 * the reason lets those callers refuse locally and say why (2026-08-26).
 */
let lastEnrolError: string | null = null;

/** The reason the most recent enrolment failed, for callers that must have a WIA. */
export function lastWiaError(): string | null {
    return lastEnrolError;
}

/** The cached WIA if present and comfortably unexpired, else null. Never prompts. */
export async function getValidWia(): Promise<string | null> {
    try {
        const raw = await SecureStore.getItemAsync(WIA_STORE_KEY);
        if (!raw) return null;
        const s = JSON.parse(raw) as StoredWia;
        // Only a WIA for the WIA key this phone signs with now: one bound to
        // another key (the DID key, before the split) would be refused with
        // every request.
        const keyId = currentKeyId();
        if (!keyId || s.keyId !== keyId || !(await wiaKeyExists(keyId))) return null;
        if (s.jwt && s.expiresAt - REFRESH_SKEW_MS > Date.now()) return s.jwt;
        return null;
    } catch {
        return null;
    }
}

/**
 * Return a valid WIA, enrolling (or refreshing) if needed. Enrolment proves
 * possession of the holder key (a biometric-gated signature), so only call this
 * from a flow where a biometric prompt is expected. Best-effort by contract: the
 * caller treats a thrown/na result as "no WIA" and proceeds (the enclave gate is
 * fail-open during rollout).
 */
export async function ensureWia(): Promise<string | null> {
    const cached = await getValidWia();
    if (cached) return cached;
    if (inflight) return inflight;
    inflight = enrol().finally(() => {
        inflight = null;
    });
    return inflight;
}

/**
 * The wallet's verifier-facing device key (services/wia-key): the key the WIA
 * names, which signs every request to a verifier. Enrols for a WIA first when
 * the key does not exist yet, so call it only where a biometric is expected.
 * The DID key ('privasys-wallet-default') is never used for verifiers.
 */
export async function verifierDeviceKeyId(): Promise<string> {
    const existing = currentKeyId();
    if (existing && (await wiaKeyExists(existing))) return existing;
    await ensureWia();
    const keyId = currentKeyId();
    if (!keyId || !(await wiaKeyExists(keyId))) {
        throw new Error(`this phone has no device key for verifiers${lastEnrolError ? `: ${lastEnrolError}` : ''}`);
    }
    return keyId;
}

/** The verifier-facing device key's public key: base64url SEC1 uncompressed P-256. */
export async function verifierDevicePublicKey(): Promise<string> {
    return (await wiaPublicKey(await verifierDeviceKeyId())).publicKey;
}

/** Sign base64url bytes with the verifier-facing device key: DER, base64url. */
export async function signForVerifier(dataB64url: string): Promise<string> {
    return signWithWiaKey(await verifierDeviceKeyId(), dataB64url);
}

/** Drop the cached WIA (e.g. on sign-out / holder-key rotation). */
export async function clearWia(): Promise<void> {
    try {
        await SecureStore.deleteItemAsync(WIA_STORE_KEY);
    } catch {
        /* ignore */
    }
}

async function walletSessionToken(): Promise<string> {
    // Reuse the cached wallet session when still valid so enrolment adds no
    // extra sign-in prompt; otherwise fall through to a (biometric) sign-in.
    const acct = useAuthStore.getState().privasysId;
    if (acct?.sessionToken && Date.now() < acct.sessionExpiresAt) return acct.sessionToken;
    const s = await ensurePrivasysSession();
    return s.sessionToken;
}

/** privasys.id refused a WIA call, with its status and, for a refused attestation, its reason code. */
class IdpError extends Error {
    constructor(
        message: string,
        readonly status: number,
        readonly reason?: string
    ) {
        super(message);
    }
}

async function idp<T>(path: string, token: string, body: unknown): Promise<T> {
    const res = await fetch(`${IDP_BASE_URL}${path}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer wallet:${token}` },
        body: JSON.stringify(body ?? {})
    });
    if (!res.ok) {
        const text = await res.text();
        let reason: string | undefined;
        try {
            const r = (JSON.parse(text) as { reason?: unknown }).reason;
            if (typeof r === 'string') reason = r;
        } catch {
            /* not JSON */
        }
        throw new IdpError(`WIA ${path} failed (${res.status}): ${text.slice(0, 200)}`, res.status, reason);
    }
    return (await res.json()) as T;
}

/**
 * Whether privasys.id refused an enrolment in the one way a new attested key
 * answers: 403 "android-challenge", it has no record of this key for this
 * identity, the leaf differs from the one it keeps, or the record is over a
 * year old. Any other refusal ("android-revoked", "android-device-unlocked",
 * "android-revocation-unknown", a session, a server error) a new key would
 * not cure, so none is retried with one.
 */
function refusedTheKey(e: unknown): boolean {
    return e instanceof IdpError && e.status === 403 && e.reason === 'android-challenge';
}

async function enrol(): Promise<string | null> {
    try {
        const token = await walletSessionToken();
        const keyId = wiaKeyId(useAuthStore.getState().privasysId?.userId ?? '');
        let out: { wia: string; expires_at: number } | null;
        try {
            out = await enrolWith(token, keyId, false);
        } catch (e) {
            // Android: the attested key on this phone no longer stands at
            // privasys.id. Make a new one, for a fresh challenge, once.
            if (!(wiaKeyIsAttested() && e instanceof KeptKeyRefused)) throw e;
            out = await enrolWith(token, keyId, true);
        }
        if (!out) return null;

        const stored: StoredWia = { jwt: out.wia, expiresAt: out.expires_at * 1000, keyId };
        await SecureStore.setItemAsync(WIA_STORE_KEY, JSON.stringify(stored));
        return out.wia;
    } catch (e) {
        // Soft rollout: enrolment failures must never break identity verification.
        lastEnrolError = e instanceof Error ? e.message : String(e);
        console.warn('[WIA] enrolment skipped:', lastEnrolError);
        return null;
    }
}

/** privasys.id refused a kept attested key: a new one may be made, once. */
class KeptKeyRefused extends Error {}

/**
 * One enrolment with the WIA key (services/wia-key). `fresh` makes a new
 * attested key for this challenge even when one exists (Android).
 */
async function enrolWith(token: string, keyId: string, fresh: boolean): Promise<{ wia: string; expires_at: number } | null> {
    const { challenge } = await idp<{ challenge: string; expires_in: number }>('/wia/challenge', token, {});

    // Android: the attested key and its chain. A new key's certificate carries
    // this challenge; a kept one's carries the challenge it was made for, which
    // privasys.id has on record.
    let chain: string[] | undefined;
    let made = false;
    if (fresh || !(await wiaKeyExists(keyId))) {
        const info = await makeWiaKey(keyId, challenge);
        chain = info.chain;
        made = true;
    } else if (wiaKeyIsAttested()) {
        chain = await NativeKeys.attestationChain(keyId);
    }

    // Proof of possession: the WIA key signs the fresh challenge. Signed first
    // so a key the hardware has retired is reported as such, rather than as a
    // public key read from a key that cannot sign.
    const holderSig = await signWithWiaKey(keyId, challenge);
    const holderKeyInfo = await wiaPublicKey(keyId);
    const holderPub = holderKeyInfo.publicKey; // b64url SEC1

    // Never post a half-built proof. The iOS module used to report failure
    // by RETURNING an error object, so these came through as undefined,
    // JSON.stringify dropped them, and the IdP answered "holder
    // proof-of-possession signature is invalid" — an accurate statement
    // about an empty signature that read as a cryptographic fault
    // (2026-08-26). NativeKeys now throws, and this is the belt to that
    // brace: a future native change cannot quietly reintroduce it.
    if (!holderPub) throw new Error('holder public key unavailable');
    if (!holderSig) throw new Error('holder key produced no signature');

    const attestation = wiaKeyIsAttested()
        ? { chain }
        : await acquireDeviceAttestation(challenge, holderPub);
    if (!attestation) return null; // no attestation available (e.g. simulator) → skip, stay WIA-less

    const platform = Platform.OS === 'ios' ? 'ios' : 'android';
    const walletVersion =
        (Constants.expoConfig?.version as string | undefined) ??
        (Constants.expoConfig?.extra?.['CODE_VERSION'] as string | undefined) ??
        '';

    try {
        return await idp<{ wia: string; expires_at: number; level: string }>('/wia/enrol', token, {
            platform,
            holder_pub: holderPub,
            challenge,
            holder_sig: holderSig,
            attestation,
            wallet_version: walletVersion,
            // How this phone verifies its holder, so a relying party that
            // needs a biometric can tell a passcode-gated key apart.
            key_protection: await holderKeyProtection(holderKeyInfo?.protection)
        });
    } catch (e) {
        if (!made && refusedTheKey(e)) throw new KeptKeyRefused(e instanceof Error ? e.message : String(e));
        throw e;
    }
}

/**
 * Produce the iOS device-integrity evidence the IdP validates, bound to this
 * challenge and holder key: App Attest, whose nonce commits to clientDataHash
 * = SHA-256(challenge ‖ holder_pub). (Android sends the WIA key's own Keystore
 * attestation chain instead.) Returns null when device attestation is
 * unavailable, so the wallet degrades to WIA-less rather than throwing during
 * the soft rollout.
 *
 * iOS uses a FRESH, WIA-scoped App Attest key per enrolment (reset → generate
 * → attest), so every enrol carries a full attestation object — the shape the
 * IdP's strict mode requires. A key attests only once, and the legacy key is
 * shared with the attestation-server flow, so reusing keys degrades to
 * assertions that strict mode rejects. Keys are cheap; enrolment is rare
 * (WIA TTL is days), so a per-enrol key costs one Apple round-trip.
 */
const WIA_ATTEST_SCOPE = 'wia';

async function acquireDeviceAttestation(
    challengeB64url: string,
    holderPubB64url: string
): Promise<Record<string, unknown> | null> {
    try {
        const state = await AppAttest.getState(WIA_ATTEST_SCOPE);
        if (!state.supported) return null;

        if (Platform.OS !== 'ios') return null;
        {
            // Fresh key per enrolment → always a full attestation object.
            //
            // Pass the RAW client data (challenge ‖ holder_pub), NOT its hash:
            // the native module SHA-256-hashes its input once before calling
            // DCAppAttestService (App Attest takes a clientDataHash), so the
            // nonce Apple certifies is SHA-256(authData ‖ SHA-256(clientData))
            // — exactly what the IdP recomputes. A pre-hashed value here gets
            // hashed a second time and enrolment fails with "nonce does not
            // bind this challenge and holder key".
            await AppAttest.reset(WIA_ATTEST_SCOPE);
            const keyId = await AppAttest.generateKey(WIA_ATTEST_SCOPE);
            const clientData = clientDataB64Std(challengeB64url, holderPubB64url);
            const blob = await AppAttest.attestKey(clientData, WIA_ATTEST_SCOPE);
            return { key_id: keyId, attestation: blob };
        }

    } catch (e) {
        console.warn('[WIA] device attestation unavailable:', e instanceof Error ? e.message : e);
        return null;
    }
}

/** base64 (standard) of the raw client data: challenge_bytes ‖ holder_pub_bytes. */
function clientDataB64Std(challengeB64url: string, holderPubB64url: string): string {
    return bytesToBase64Std(clientDataBytes(challengeB64url, holderPubB64url));
}

function clientDataBytes(challengeB64url: string, holderPubB64url: string): Uint8Array<ArrayBuffer> {
    const a = base64urlToBytes(challengeB64url);
    const b = base64urlToBytes(holderPubB64url);
    const joined = new Uint8Array(a.length + b.length);
    joined.set(a, 0);
    joined.set(b, a.length);
    return joined;
}

function bytesToBase64Std(bytes: Uint8Array): string {
    let bin = '';
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin);
}
