// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Which sign-ins this phone opened a privasys.id push for, and the identity
 * each is for (services/notified-sign-in). Apart, so the request fetch and the
 * connect screen can ask without loading the push keys.
 *
 * In memory only, and set only from a push this phone opened: never from a
 * payload, which a scanned code could write too.
 */

const notifiedRefs = new Map<string, string>();

/** A push this phone opened names sign-in `ref`, for identity `userId`. */
export function rememberNotified(ref: string, userId: string): void {
    notifiedRefs.set(ref, userId);
}

/** The identity a sign-in this phone was notified of is for, or null. */
export function notifiedIdentity(ref: string): string | null {
    return notifiedRefs.get(ref) ?? null;
}

/**
 * The headers that fetch a notified sign-in's request: this phone's push token
 * and a fresh proof by its push-bind key. Empty for a sign-in this phone was
 * not notified of (a code it scanned), or without a push token.
 *
 * The token is read from the system when the wallet does not hold it yet: a
 * tap on the notification often starts the wallet, and the tap is handled
 * before the wallet has registered its token. Sent without one, privasys.id
 * answers the request as not this phone's, and the holder was told it was
 * already answered or had expired.
 */
export async function notifiedRequestHeaders(ref: string): Promise<Record<string, string>> {
    if (!notifiedRefs.has(ref)) return {};
    // Loaded only for a notified sign-in.
    // eslint-disable-next-line @typescript-eslint/no-require-imports
    const { ensurePushToken } = require('./push-token') as typeof import('./push-token');
    // eslint-disable-next-line @typescript-eslint/no-require-imports
    const { signInRequestProof } = require('./push-bind') as typeof import('./push-bind');
    const token = await ensurePushToken();
    if (!token) {
        console.warn('[notifications] no push token: the notified sign-in is asked for without this phone\'s proof');
        return {};
    }
    return {
        'X-Privasys-Push-Token': token,
        'X-Privasys-Push-Proof': await signInRequestProof(token, ref),
    };
}

/**
 * The passkey a sign-in runs with. A sign-in this phone was notified of is
 * for one identity, the one whose key opened its push: only that identity's
 * passkey for the site, whatever the holder chose there, and none when this
 * phone does not hold it (privasys.id would end the sign-in). Any other
 * sign-in takes the holder's choice for the site (`chosen`).
 */
export function credentialForSignIn<C extends { rpId: string; userHandle?: string }>(
    credentials: readonly C[],
    p: { rpId: string; sessionId?: string },
    idOf: (c: C) => string,
    chosen: (rpId: string) => C | undefined,
): C | undefined {
    const asUser = p.sessionId ? notifiedIdentity(p.sessionId) : null;
    if (!asUser) return chosen(p.rpId);
    return credentials.find((c) => c.rpId === p.rpId && !!c.userHandle && idOf(c) === asUser);
}

/** Forget them all (Clear All Data, tests). */
export function clearNotified(): void {
    notifiedRefs.clear();
}
