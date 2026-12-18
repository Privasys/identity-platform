// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * A sign-in privasys.id notified every phone of the identity about, instead of
 * the relay notifying the one phone a browser remembered.
 *
 * The push says nothing in the clear: its payload, sealed to this phone
 * ({v:1, type:"sign-in", ref, exp}), names the sign-in (ref, its session id).
 * The identity it is for is the one whose key opened it. The wallet then
 * fetches the request from privasys.id with a proof made by this phone's
 * push-bind key (services/push-bind); privasys.id answers only a phone whose
 * bound push target is on that identity, and 404 to anyone else, as for a
 * sign-in it does not know. The answer carries the relay the browser waits
 * on, which the wallet connects to from there, never from the push. The
 * connect screen signs in as that identity only (notifiedIdentity): privasys.id
 * ends the sign-in if any other answers.
 *
 * Once signed in, the wallet asks privasys.id for a reach handle bound to
 * that identity and that site, and hands it to the browser beside the push
 * token: the browser then reaches every phone of the identity, not this one.
 */

import { authRequestPayload } from '@/services/sign-in-push';
import { IDP_URL } from '@/services/idp-host';
import { openPushPayloadAs } from '@/services/push-key';
import { openSealedNotificationAs } from '@/services/notify-seal';
import { notifiedRequestHeaders, rememberNotified } from '@/services/notified-sign-in-state';

export const SIGN_IN_TYPE = 'sign-in';

/** What a sign-in push opens to on this phone. */
export interface NotifiedSignIn {
    ref: string;
    /** Unix seconds. */
    exp: number;
    /** The identity the sign-in is for: the one whose key opened the push. */
    userId: string;
}

const REF = /^[A-Za-z0-9_-]{8,128}$/;

export { notifiedIdentity, notifiedRequestHeaders } from '@/services/notified-sign-in-state';

/**
 * Open a sign-in push. Null when it is not one, does not open here, or is
 * malformed. The identity is the one whose key opened it; a push opened by
 * the main account's key is not a sign-in to anything and is refused.
 */
export async function openSignInPush(data: Record<string, unknown>): Promise<NotifiedSignIn | null> {
    if (data?.type !== SIGN_IN_TYPE) return null;
    const v2 = typeof data.sealed_v2 === 'string' ? data.sealed_v2 : '';
    const pushId = typeof data.push_id === 'string' ? data.push_id : '';
    const sealed = typeof data.sealed === 'string' ? data.sealed : '';
    const opened =
        v2 && pushId ? await openPushPayloadAs(v2, SIGN_IN_TYPE, pushId) : sealed ? await openSealedNotificationAs(sealed, SIGN_IN_TYPE) : null;
    if (!opened || !opened.userId) return null;
    const p = opened.payload;
    if (p?.v !== 1 || p.type !== SIGN_IN_TYPE || typeof p.ref !== 'string' || !REF.test(p.ref)) return null;
    const exp = typeof p.exp === 'number' && Number.isSafeInteger(p.exp) ? p.exp : 0;
    rememberNotified(p.ref, opened.userId);
    return { ref: p.ref, exp, userId: opened.userId };
}

/** What GET /session/request answers for a notified sign-in, as far as this module reads it. */
interface NotifiedAnswer {
    session_id?: unknown;
    relay?: unknown;
}

/**
 * The connect screen's payload for a notified sign-in: the relay fields
 * privasys.id holds for it, read the way the relay's own push was. The
 * identity stays with notifiedIdentity(ref). Null when privasys.id does not answer it to this
 * phone (answered on another phone, over, or not this phone's), or the
 * answer is unusable.
 */
export async function notifiedPayload(n: NotifiedSignIn): Promise<string | null> {
    const res = await fetch(`${IDP_URL}/session/request?session_id=${encodeURIComponent(n.ref)}`, {
        cache: 'no-store',
        headers: await notifiedRequestHeaders(n.ref),
    });
    if (res.status === 404) return null;
    if (!res.ok) throw new Error(`privasys.id did not answer the sign-in (HTTP ${res.status})`);
    const body = (await res.json()) as NotifiedAnswer;
    const relay = body?.relay;
    if (body?.session_id !== n.ref || !relay || typeof relay !== 'object' || Array.isArray(relay)) return null;
    const fields: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(relay as Record<string, unknown>)) if (typeof v === 'string') fields[k] = v;
    // The relay's session is this sign-in's: a relay naming another is not used.
    if (fields.sessionId !== n.ref) return null;
    return authRequestPayload({ ...fields, type: 'auth-request' });
}

/**
 * A reach handle for the browser, bound by privasys.id to the identity that
 * just signed in and this sign-in's site. Null when privasys.id gives none
 * (an older version, or anything else): the browser then keeps the push token.
 */
export async function mintReachHandle(sessionToken: string, ref: string): Promise<string | null> {
    try {
        const res = await fetch(`${IDP_URL}/wallet/reach-handle`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Authorization: `Bearer wallet:${sessionToken}` },
            body: JSON.stringify({ session_id: ref }),
        });
        if (!res.ok) return null;
        const b = (await res.json()) as { handle?: unknown };
        return typeof b?.handle === 'string' && /^prh1\.[A-Za-z0-9_.-]{16,256}$/.test(b.handle) ? b.handle : null;
    } catch {
        return null;
    }
}

/** Forget every browser that can reach this identity's phones. */
export async function forgetReachHandles(sessionToken: string): Promise<boolean> {
    const res = await fetch(`${IDP_URL}/wallet/reach-handles`, {
        method: 'DELETE',
        headers: { Authorization: `Bearer wallet:${sessionToken}` },
    });
    return res.ok;
}
