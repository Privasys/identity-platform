// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

import { Redirect, useLocalSearchParams } from 'expo-router';

import { DEFAULT_RELAY_HOST } from '@/services/descriptor';

/** The JSON a legacy code carries, or null. */
function fromBase64Url(p: string): string | null {
    try {
        const b64 = p.replace(/-/g, '+').replace(/_/g, '/');
        return atob(b64.padEnd(Math.ceil(b64.length / 4) * 4, '='));
    } catch {
        return null;
    }
}

/**
 * Universal link handler for QR deep links. The connect screen does the rest:
 * it reads nothing a code points to before privasys.id has said what the
 * request is.
 *
 *   1. Short form: https://privasys.id/scp?v=1&s=<sessionId>&h=<sha256-prefix>&r=<relayHost>
 *      The details are at the relay, pinned by the hash.
 *   2. Legacy long form: https://privasys.id/scp?p=<base64url(JSON)>
 */
export default function ScpRedirect() {
    const { p, v, s, h, r } = useLocalSearchParams<{ p?: string; v?: string; s?: string; h?: string; r?: string }>();
    const payload =
        v && s && h
            ? JSON.stringify({ sessionId: s, descriptor: { relayHost: r || DEFAULT_RELAY_HOST, hash: h } })
            : p
                ? fromBase64Url(p)
                : null;
    if (!payload) return <Redirect href="/(tabs)" />;
    return <Redirect href={{ pathname: '/connect', params: { payload, source: 'qr' } }} />;
}
