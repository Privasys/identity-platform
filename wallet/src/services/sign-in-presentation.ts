// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * A sign-in that asks for verifier credentials (F5): the steps around the
 * passkey ceremony.
 *
 *  1. Before it (prepare): the credential to present, if the wallet holds one
 *     for the request privasys.id stated (never the QR's or a push's claim)
 *     and for the values the holder chose on the sign-in card. When it holds
 *     none, it asks the verifier for credentials from the check it already
 *     keeps for the chosen value (credential-pool), then looks again. When
 *     there is one, the sign-in's own Face ID opens the holder keys' window
 *     (HolderWindow). On iOS the passkey's signature rides that prompt.
 *  2. The passkey ceremony, with f5=1 on its complete.
 *  3. After it (send): on the session it returned, the presentation of the
 *     claims the holder approved on the sign-in card, or "none". privasys.id
 *     waits for one of the two, so "none" is always sent rather than nothing,
 *     including when building the presentation fails. Why it was "none" is
 *     logged, so a withheld detail can be traced from the wallet's log.
 */

import { fillPoolForValue } from './credential-pool';
import { deregisterPending, openStoreChecked } from './credential-reset';
import { buildPresentation, findPresentable, HolderWindow, postPresentation, type Presentable } from './oid4vp';
import type { PresentationRequest } from './presentation-request';

/** After a fill whose credentials matched nothing chosen, how long no fill is tried for that value. */
export const UNMATCHED_FILL_BACKOFF_MS = 60 * 60 * 1000;
const unmatchedFillAt = new Map<string, number>();
const fillMemo = (claim: string, value: string) => `${claim}\u0000${value.trim().toLowerCase()}`;

export interface PreparedPresentation {
    request: PresentationRequest;
    presentable: Presentable | null;
    window: HolderWindow | null;
    /** Why there is nothing to present, for the log; absent when there is something. */
    why?: string;
}

/**
 * The values the holder chose to share for the claims the request asks for:
 * approved claims with a value only. `valueOf` is the resolver the sign-in
 * card and the disclosure use (selfAssertedValue).
 */
export function chosenClaimValues(
    request: PresentationRequest,
    approved: ReadonlySet<string> | null,
    valueOf: (claim: string) => string | undefined,
): Record<string, string> {
    const out: Record<string, string> = {};
    if (!approved) return out;
    for (const claim of request.claims) {
        if (!approved.has(claim)) continue;
        const v = valueOf(claim);
        if (v) out[claim] = v;
    }
    return out;
}

/**
 * Before the passkey: what will be presented, and the sign-in's Face ID when
 * there is something to present. Never throws: anything that fails means
 * "none" is sent after the ceremony.
 */
export async function preparePresentation(
    request: PresentationRequest,
    chosen: Readonly<Record<string, string>>,
    prompt: string,
    cancel: string,
): Promise<PreparedPresentation> {
    const nothing = (why: string): PreparedPresentation => {
        console.log(`[sign-in-presentation] nothing to present: ${why}`);
        return { request, presentable: null, window: null, why };
    };
    try {
        const names = Object.keys(chosen);
        if (names.length === 0) return nothing('the holder shares none of the claims asked for');
        await openStoreChecked();
        let presentable = await findPresentable(request, undefined, chosen);
        let filled = '';
        if (!presentable) {
            // The pool ran out, or never had one for this value: the check the
            // wallet keeps is issued from again until it expires. A fill whose
            // credentials still did not match is not repeated within the hour:
            // the verifier issues a limited number a day.
            for (const name of names) {
                const memo = fillMemo(name, chosen[name]);
                if (Date.now() - (unmatchedFillAt.get(memo) ?? -Infinity) < UNMATCHED_FILL_BACKOFF_MS) continue;
                if (await fillPoolForValue(name, chosen[name])) {
                    filled = memo;
                    break;
                }
            }
            presentable = await findPresentable(request, undefined, chosen);
            if (!presentable && filled) unmatchedFillAt.set(filled, Date.now());
        }
        if (!presentable) {
            return nothing(
                filled
                    ? `credentials were issued, but none holds the chosen ${names.join(', ')} as proven`
                    : `no credential holds the chosen ${names.join(', ')}, and none could be issued`,
            );
        }
        const window = await HolderWindow.open(prompt, cancel);
        if (!window) return nothing('the holder declined the Face ID');
        console.log(`[sign-in-presentation] presenting ${presentable.claims.map((c) => c.name).join(', ')}`);
        return { request, presentable, window };
    } catch (e) {
        return nothing(e instanceof Error ? e.message : String(e));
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
    // What the credential holds for the chosen values, and still approved.
    const chosen = presentable && approved ? presentable.claims.map((c) => c.name).filter((c) => approved.has(c)) : [];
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
    } else if (presentable && window) {
        console.warn(`[sign-in-presentation] sending none: ${clear ? 'no approved claim left to present' : 'a deregistration is still owed'}`);
    } else {
        console.log(`[sign-in-presentation] sending none: ${prepared.why ?? 'nothing prepared'}`);
    }
    await postPresentation(sessionToken, sessionId, { none: true });
    return 'none';
}
