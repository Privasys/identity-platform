// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * One JSON call to privasys.id. A failed fetch throws as fetch threw it; any
 * HTTP status comes back with the parsed body, or a null body when the
 * response is not JSON. Callers that need a different error on a failed
 * fetch wrap this.
 */

const IDP_BASE = process.env['EXPO_PUBLIC_IDP_URL'] || 'https://privasys.id';

export async function idpJson<T>(path: string, init: RequestInit = {}): Promise<{ status: number; body: T | null }> {
    const res = await fetch(`${IDP_BASE}${path}`, init);
    let body: T | null = null;
    try {
        body = (await res.json()) as T;
    } catch {
        body = null;
    }
    return { status: res.status, body };
}
