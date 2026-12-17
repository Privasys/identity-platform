// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * The connect screen's payload from a sign-in push. Apart from the push
 * router, so the notification tray can read one without importing the router.
 */

import { DEFAULT_RELAY_HOST } from './descriptor';

type Data = Record<string, unknown>;

/** Parse the broker's JSON-array-string host list ("[\"a\",\"b\"]") safely. */
function parseHostList(v: unknown): string[] | undefined {
    if (Array.isArray(v)) return v.filter((h): h is string => typeof h === 'string');
    if (typeof v !== 'string' || !v) return undefined;
    try {
        const arr = JSON.parse(v);
        return Array.isArray(arr) ? arr.filter((h): h is string => typeof h === 'string') : undefined;
    } catch {
        return undefined;
    }
}

/** Relay host for a broker URL (`wss://relay.privasys.org/relay` → host). */
function relayHostFrom(brokerUrl: unknown): string {
    try {
        return new URL(String(brokerUrl ?? '')).host || DEFAULT_RELAY_HOST;
    } catch {
        return DEFAULT_RELAY_HOST;
    }
}

/**
 * The connect screen's payload from an auth-request or a voucher-request
 * notification, or null when it is neither or is missing what it needs.
 */
export function authRequestPayload(data: Data): string | null {
    // Voucher-only: extend a LIVE session to an additional enclave with one
    // biometric, no sign-in ceremony. Needs the target host, the IdP session
    // row (sid) the browser is polling and a throwaway sdkPub to read enc_pub.
    if (data?.type === 'voucher-request') {
        if (!data.appHost || !data.rpId || !data.sid || !data.sdkPub) return null;
        return JSON.stringify({
            mode: 'voucher-only',
            appHost: data.appHost,
            rpId: data.rpId,
            sid: data.sid,
            sdkPub: data.sdkPub,
            clientId: data.clientId,
            // As sent: resolveSignIn keeps only what it can read.
            site: data.site,
            spend: data.spend,
        });
    }
    if (data?.type !== 'auth-request' || !data.origin || !data.sessionId || !data.rpId) {
        return null;
    }
    return JSON.stringify({
        origin: data.origin,
        sessionId: data.sessionId,
        rpId: data.rpId,
        brokerUrl: data.brokerUrl,
        // What is too long for a notification is at the relay: which
        // attributes are asked for, and their vouchers.
        descriptor:
            typeof data.descriptorHash === 'string' && data.descriptorHash
                ? { relayHost: relayHostFrom(data.brokerUrl), hash: data.descriptorHash }
                : undefined,
        // Session-relay fields. Only present when the requesting SDK
        // opted into the sealed-session bootstrap. `appHost` is the
        // attestation target: omitting it makes the wallet fall back
        // to attesting `rpId` (typically the IdP at `privasys.id`,
        // which has no enclave measurements), producing a bogus
        // `Passkey (no enclave)` trust row.
        mode: data.mode,
        sdkPub: data.sdkPub,
        appHost: data.appHost,
        nonce: data.nonce,
        expectedAppSni: data.expectedAppSni,
        // Multi-app attestation: additional enclave hosts to voucher in the
        // same ceremony. Expo push data values are strings, so the broker
        // sends a JSON-array string; parse defensively.
        extraAppHosts: parseHostList(data.extraAppHosts),
    });
}
