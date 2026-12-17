// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

/**
 * The page this frame serves: its origin, pinned from its parent's first
 * message. A frame never changes pages without being reloaded.
 */

let servedOrigin: string | null = null;

/** Whether a message comes from the page this frame serves; the first one pins it. */
export function fromServedPage(e: MessageEvent): boolean {
    if (window.parent === window || e.source !== window.parent) return false;
    if (servedOrigin === null) servedOrigin = e.origin;
    return e.origin === servedOrigin;
}

/**
 * The served page's origin, as pinned; null before its first message. Never a
 * value the page supplies: privasys.id names it in a voucher's statement (which
 * site opened the session) and the wallet shows it on the approval.
 */
export function servedPageOrigin(): string | null {
    return servedOrigin;
}
