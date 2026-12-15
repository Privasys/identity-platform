// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * An iPhone holder key's key attestation (F5): privasys.id's statement
 * (privasys-key-attestation+jwt) that this wallet, proven by App Attest, holds
 * a key with this thumbprint, for this c_nonce. Made at send time.
 *
 * The App Attest assertion is over a labelled client data, so no other
 * assertion by the same App Attest key reads as this one:
 *   clientData = "privasys-key-attestation/v1\n" + key_hash + "\n" + c_nonce
 *   clientDataHash = SHA-256(clientData)
 * with key_hash the holder key's RFC 7638 thumbprint (base64url, as ASCII).
 * The App Attest key is the WIA's (the one privasys.id keeps for this wallet).
 */

import { sha256 } from '@/services/crypto';
import { useAuthStore } from '@/stores/auth';

import * as AppAttest from '../../modules/app-attest/src/index';
import { ensurePrivasysSession } from './privasys-id';
import { clearWia, ensureWia } from './wia';

const IDP_BASE_URL = process.env['EXPO_PUBLIC_IDP_URL'] || 'https://privasys.id';
const DOMAIN = 'privasys-key-attestation/v1';
/** The App Attest key scope the WIA enrols with (services/wia). */
const WIA_ATTEST_SCOPE = 'wia';

/** The client data hash the App Attest assertion signs. */
export function keyAttestationClientDataHash(keyHash: string, cNonce: string): Uint8Array {
    return sha256(new TextEncoder().encode(`${DOMAIN}\n${keyHash}\n${cNonce}`));
}

function base64Std(bytes: Uint8Array): string {
    let s = '';
    for (const b of bytes) s += String.fromCharCode(b);
    return btoa(s);
}

async function sessionToken(): Promise<string> {
    const acct = useAuthStore.getState().privasysId;
    if (acct?.sessionToken && Date.now() < acct.sessionExpiresAt) return acct.sessionToken;
    return (await ensurePrivasysSession()).sessionToken;
}

/**
 * privasys.id no longer knows the cached session (it keeps wallet sessions in
 * memory, so a restart ends them before their expiry): drop it, so the next
 * request signs in again.
 */
function dropSession(): void {
    const store = useAuthStore.getState();
    const slot = store.privasysId;
    if (slot?.sessionToken) store.setPrivasysId({ ...slot, sessionToken: '', sessionExpiresAt: 0 });
}

/**
 * privasys.id has no App Attest key that passed its full checks for this
 * wallet (none was ever recorded, or it is too old). A new wallet attestation
 * records one.
 */
const NO_RECORDED_KEY = /no strict-checked App Attest key|enrol again/;

/** After one new enrolment, none again for this long, whatever privasys.id answers. */
export const REENROL_PAUSE_MS = 10 * 60 * 1000;
let lastReenrolAt = 0;

/** privasys.id's key attestation statement for a holder key (iOS). */
export async function iosKeyAttestation(keyHash: string, cNonce: string): Promise<string> {
    try {
        return await askKeyAttestation(keyHash, cNonce);
    } catch (e) {
        if (!(e instanceof NoRecordedKey)) throw e;
        // Once, and not again for REENROL_PAUSE_MS across calls: privasys.id
        // can never set off a run of biometric prompts.
        if (Date.now() - lastReenrolAt < REENROL_PAUSE_MS) {
            throw new Error('key attestation refused (403): no recorded App Attest key, and the wallet enrolled again only minutes ago');
        }
        lastReenrolAt = Date.now();
        // A fresh wallet attestation (a new App Attest key, fully attested),
        // then the same request with that key.
        await clearWia();
        if (!(await ensureWia())) throw new Error('key attestation refused (403): the wallet could not enrol again');
        return askKeyAttestation(keyHash, cNonce);
    }
}

class NoRecordedKey extends Error {}

/**
 * privasys.id's own reason for a 403, for the log: one of its fixed sentences
 * (key-attestation.go), never anything the wallet sent. Letters, spaces and
 * a few marks only, at most 120 characters.
 */
function refusalText(body: string): string {
    let error: unknown;
    try {
        error = (JSON.parse(body) as { error?: unknown }).error;
    } catch {
        return '';
    }
    if (typeof error !== 'string' || !/^[A-Za-z0-9 ;:,.'()-]{1,120}$/.test(error)) return '';
    return `: ${error}`;
}

async function askKeyAttestation(keyHash: string, cNonce: string): Promise<string> {
    const state = await AppAttest.getState(WIA_ATTEST_SCOPE);
    if (!state.supported || !state.keyId) throw new Error('this phone has no App Attest key for the wallet attestation');
    const assertion = await AppAttest.generateAssertion(base64Std(keyAttestationClientDataHash(keyHash, cNonce)), WIA_ATTEST_SCOPE);
    const body = JSON.stringify({ key_id: state.keyId, assertion, key_hash: keyHash, c_nonce: cNonce });
    const send = async () =>
        fetch(`${IDP_BASE_URL}/wia/key-attestation`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Authorization: `Bearer wallet:${await sessionToken()}` },
            body,
        });
    let res = await send();
    if (res.status === 401) {
        // A session privasys.id has forgotten: sign in again, once. The
        // assertion is not spent, as the request was refused before it.
        dropSession();
        res = await send();
    }
    if (!res.ok) {
        const reason = res.status === 403 ? await res.text().catch(() => '') : '';
        if (NO_RECORDED_KEY.test(reason)) throw new NoRecordedKey('key attestation refused (403): no recorded App Attest key');
        throw new Error(`key attestation refused (${res.status})${refusalText(reason)}`);
    }
    const out = (await res.json()) as { statement?: unknown };
    if (typeof out.statement !== 'string' || out.statement.split('.').length !== 3) throw new Error('no key attestation statement');
    return out.statement;
}
