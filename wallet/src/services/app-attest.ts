// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * App Attest token service.
 *
 * Obtains a short-lived JWT from the auth broker by proving the app's
 * authenticity via iOS App Attest or Android Play Integrity.
 * The returned token is used as a bearer credential when calling the
 * attestation server through the native RA-TLS verify() path.
 */

import { Platform } from 'react-native';
import * as AppAttest from '../../modules/app-attest/src/index';

const BROKER_BASE = 'https://relay.privasys.org';

/**
 * Get a short-lived attestation-server token from the broker.
 *
 * Flow:
 *   1. Ensure an App Attest key exists (generated + attested).
 *   2. Fetch a challenge from the broker.
 *   3. Generate an assertion (or attestation on first run) using the challenge.
 *   4. POST to /app-token with the attestation/assertion.
 *   5. Return the JWT.
 *
 * Recovery: if Apple rejects with `DCError.invalidInput` (numeric code 2)
 * or `DCError.invalidKey` (3), the cached keyId in the Keychain is stale
 * (the underlying Secure Enclave key is gone — typically after an app
 * reinstall, since the Keychain entry survives but App Attest keys do
 * not). We wipe state and retry the full flow exactly once.
 *
 * Non-fatal: if a token still cannot be obtained (a device with no Play
 * services / cloud project — e.g. a debug build on an emulator or a de-Googled
 * phone — or a transient broker error), we return an empty string rather than
 * throwing. attestEnclave then treats the attestation service as unavailable,
 * and the connect flow offers the user the existing "continue anyway" recovery
 * UX — the same path as a network-unreachable service — instead of dead-ending.
 */
export function getAttestationServerToken(): Promise<string> {
    // One request at a time: callers that ask while one is running share its
    // token. Two App Attest assertions at once on the same key fail on Apple's
    // side (DCError 0), as vault cards checked together did.
    if (!inFlight) {
        inFlight = fetchToken().finally(() => {
            inFlight = null;
        });
    }
    return inFlight;
}

/** The token request now running, shared by every caller until it ends. */
let inFlight: Promise<string> | null = null;

async function fetchToken(): Promise<string> {
    try {
        return await runAttestationFlow();
    } catch (err: any) {
        if (isStaleKeyError(err)) {
            await AppAttest.reset();
            try {
                return await runAttestationFlow();
            } catch (retryErr: any) {
                return degradeToNoToken(retryErr);
            }
        }
        if (isTransientError(err)) {
            // Apple's App Attest failed on its side (DCError.unknownSystemFailure,
            // seen 2026-12-13 on two vault cards in a row): one more try, a moment later.
            await new Promise((resolve) => setTimeout(resolve, TRANSIENT_RETRY_MS));
            try {
                return await runAttestationFlow();
            } catch (retryErr: any) {
                return degradeToNoToken(retryErr);
            }
        }
        return degradeToNoToken(err);
    }
}

/** Log why the attestation-service token is unavailable and degrade to none. */
function degradeToNoToken(err: any): string {
    console.warn(
        `[app-attest] no attestation-service token (${err?.message ?? err}); ` +
        'the attestation service will be treated as unavailable'
    );
    return '';
}

/** How long to wait before the one retry after a transient App Attest failure. */
export const TRANSIENT_RETRY_MS = 1500;

/** Apple's unknownSystemFailure (DCError 0): a failure on Apple's side, worth one retry. */
function isTransientError(err: any): boolean {
    const msg: string = err?.message ?? String(err ?? '');
    return /devicecheck\.error error 0\b/.test(msg);
}

function isStaleKeyError(err: any): boolean {
    const msg: string = err?.message ?? String(err ?? '');
    // iOS surfaces `com.apple.devicecheck.error error N` for DCError. We
    // care about invalidInput (2) and invalidKey (3) — both indicate the
    // keyId we passed is no longer recognised by Apple's servers.
    return /devicecheck\.error error [23]\b/.test(msg);
}

async function runAttestationFlow(): Promise<string> {
    const platform = Platform.OS === 'ios' ? 'ios' : 'android';

    // 1. Ensure key is ready
    const state = await AppAttest.getState();
    let keyId: string;

    if (!state.keyId) {
        keyId = await AppAttest.generateKey();
    } else {
        keyId = state.keyId;
    }

    // 2. Get challenge from broker
    const challengeRes = await fetch(`${BROKER_BASE}/app-challenge`);
    if (!challengeRes.ok) {
        throw new Error(`Failed to get challenge: ${challengeRes.status}`);
    }
    const { challenge } = (await challengeRes.json()) as { challenge: string };

    // 3. Attest or assert
    let attestation: string;
    if (!state.attested) {
        // First time — attest the key with Apple/Google
        attestation = await AppAttest.attestKey(challenge);
    } else {
        // Already attested — generate an assertion
        attestation = await AppAttest.generateAssertion(challenge);
    }

    // 4. Exchange for JWT
    const tokenRes = await fetch(`${BROKER_BASE}/app-token`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
            platform,
            attestation,
            keyId,
            challenge,
        }),
    });

    if (!tokenRes.ok) {
        const body = await tokenRes.text();
        throw new Error(`Token exchange failed (${tokenRes.status}): ${body}`);
    }

    const { token } = (await tokenRes.json()) as { token: string };
    return token;
}
