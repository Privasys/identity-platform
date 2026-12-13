// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * A sign-in that asks for verifier credentials (F5): the steps around the
 * passkey ceremony.
 *
 *  1. Before it (prepare): the credential to present, if the wallet holds one
 *     for the request privasys.id stated (never the QR's or a push's claim);
 *     when there is one, the sign-in's own Face ID opens the holder keys'
 *     window (HolderWindow). On iOS the passkey's signature rides that prompt.
 *  2. The passkey ceremony, with f5=1 on its complete.
 *  3. After it (send): on the session it returned, the presentation of the
 *     claims the holder approved on the sign-in card, or "none". privasys.id
 *     waits for one of the two, so "none" is always sent rather than nothing,
 *     including when building the presentation fails.
 */

import { deregisterPending, openStoreChecked } from './credential-reset';
import { buildPresentation, findPresentable, HolderWindow, postPresentation, type Presentable } from './oid4vp';
import type { PresentationRequest } from './presentation-request';

export interface PreparedPresentation {
    request: PresentationRequest;
    presentable: Presentable | null;
    window: HolderWindow | null;
}

/**
 * Before the passkey: what will be presented, and the sign-in's Face ID when
 * there is something to present. Never throws: anything that fails means
 * "none" is sent after the ceremony.
 */
export async function preparePresentation(
    request: PresentationRequest,
    prompt: string,
    cancel: string,
): Promise<PreparedPresentation> {
    try {
        await openStoreChecked();
        const presentable = await findPresentable(request);
        if (!presentable) return { request, presentable: null, window: null };
        const window = await HolderWindow.open(prompt, cancel);
        return { request, presentable, window };
    } catch (e) {
        console.warn(`[sign-in-presentation] nothing to present: ${e instanceof Error ? e.message : String(e)}`);
        return { request, presentable: null, window: null };
    }
}

/**
 * After the passkey, on the session it opened: the presentation of the claims
 * the holder approved, or "none". Returns what was sent.
 */
export async function sendPresentation(
    prepared: PreparedPresentation,
    sessionToken: string,
    sessionId: string,
    approved: ReadonlySet<string> | null,
): Promise<'presented' | 'none'> {
    const { request, presentable, window } = prepared;
    const chosen = approved ? request.claims.filter((c) => approved.has(c)) : [];
    // Revoke before reissue: a deregistration still owed after a store reset is
    // done first, on this very session; if it cannot be, nothing is presented.
    const clear = await deregisterPending(sessionToken);
    if (presentable && window && chosen.length > 0 && clear) {
        try {
            const vpToken = await buildPresentation(request, presentable, chosen, window);
            await postPresentation(sessionToken, sessionId, { vpToken, presented: presentable, clientId: request.clientId });
            return 'presented';
        } catch (e) {
            console.warn(`[sign-in-presentation] presenting failed, sending none: ${e instanceof Error ? e.message : String(e)}`);
        }
    }
    await postPresentation(sessionToken, sessionId, { none: true });
    return 'none';
}
