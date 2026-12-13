// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * privasys.id's presentation request (F5), read strictly: the one shape this
 * wallet presents. Pure, so the sign-in request reader can use it alone.
 */

export const QUERY_ID = 'verified-attributes';
const FORMAT = 'dc+sd-jwt';
const NONCE = /^[A-Za-z0-9_-]{43}$/;
const CLAIM = /^[a-z][a-z0-9_]{0,63}$/;

/** What privasys.id asks a sign-in to present. */
export interface PresentationRequest {
    clientId: string;
    nonce: string;
    /** The vct values the credential must have. */
    vct: string[];
    /** The claims the app asks for (top-level names). */
    claims: string[];
}

/** Read privasys.id's presentation_request; null when it is absent or not the one shape this wallet presents. */
export function readPresentationRequest(raw: unknown): PresentationRequest | null {
    const r = raw as { client_id?: unknown; nonce?: unknown; dcql_query?: { credentials?: unknown; credential_sets?: unknown } } | null;
    if (!r || typeof r.client_id !== 'string' || r.client_id === '' || typeof r.nonce !== 'string' || !NONCE.test(r.nonce)) return null;
    const creds = r.dcql_query?.credentials;
    if (!Array.isArray(creds) || creds.length !== 1 || r.dcql_query?.credential_sets !== undefined) return null;
    const q = creds[0] as { id?: unknown; format?: unknown; meta?: { vct_values?: unknown }; claims?: unknown };
    if (q.id !== QUERY_ID || q.format !== FORMAT) return null;
    const vct = q.meta?.vct_values;
    if (!Array.isArray(vct) || vct.length === 0 || vct.some((v) => typeof v !== 'string' || v === '')) return null;
    if (!Array.isArray(q.claims) || q.claims.length === 0) return null;
    const claims: string[] = [];
    for (const c of q.claims) {
        const path = (c as { path?: unknown })?.path;
        if (!Array.isArray(path) || path.length !== 1 || typeof path[0] !== 'string' || !CLAIM.test(path[0])) return null;
        if (!claims.includes(path[0])) claims.push(path[0]);
    }
    return { clientId: r.client_id, nonce: r.nonce, vct: vct as string[], claims };
}

