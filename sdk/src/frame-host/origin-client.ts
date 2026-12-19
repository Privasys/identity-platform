// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

/**
 * A site with no registered client signs in as its own origin,
 * `origin:<origin>` (plans/origin-clients.md). The frame serves such a client
 * only to the page at exactly that origin, as the browser reports it, and only
 * when that page is the top window: a site that lets itself be framed would
 * otherwise sign in as itself under another site's page.
 */

export const ORIGIN_CLIENT_PREFIX = 'origin:';

/** The client a message names: its own `clientId`, or an init's config's. */
export function namedClient(data: { clientId?: unknown; config?: { clientId?: unknown } } | null | undefined): unknown {
    return data?.clientId ?? data?.config?.clientId;
}

/** Whether this frame may serve `clientId` to the page at `origin`. Any
 *  registered client passes: its origins are checked by privasys.id. */
export function originClientAllowed(clientId: unknown, origin: string, win: Window = window): boolean {
    if (typeof clientId !== 'string' || !clientId.startsWith(ORIGIN_CLIENT_PREFIX)) return true;
    if (clientId !== ORIGIN_CLIENT_PREFIX + origin) return false;
    try {
        if (win.parent !== win.top) return false;
    } catch {
        return false;
    }
    const ancestors = win.location.ancestorOrigins;
    return !ancestors || ancestors.length === 1;
}

/** The origin client this frame serves, once a message named one. */
let servedOriginClient: string | null = null;

/**
 * The guard the router runs on every message. A message that names no client
 * is checked as the frame's origin client, when it serves one, so no handler
 * that falls back on earlier state skips the check (it fails closed).
 */
export function messageAllowed(data: Parameters<typeof namedClient>[0], origin: string, win: Window = window): boolean {
    const named = namedClient(data);
    const client = named ?? servedOriginClient;
    if (!originClientAllowed(client, origin, win)) return false;
    if (typeof named === 'string' && named.startsWith(ORIGIN_CLIENT_PREFIX)) servedOriginClient = named;
    return true;
}

/** For tests: forget the served origin client. */
export function resetServedOriginClient(): void {
    servedOriginClient = null;
}
