// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

/** A reach handle: what privasys.id gives a wallet for this browser and
 *  site (`prh1.` and 22 base64url characters). It reaches every phone of
 *  the identity it names, for this site only. */
export function isReachHandle(v: unknown): v is string {
    return typeof v === 'string' && /^prh1\.[A-Za-z0-9_-]{16,64}$/.test(v);
}

/** Whether v may go to the relay's /notify: a phone's own push token. A
 *  reach handle, or anything shaped like the start of one, is for
 *  privasys.id's /session/notify only and is never sent to the relay. */
export function isRelayToken(v: unknown): v is string {
    return typeof v === 'string' && v !== '' && !v.startsWith('prh1.');
}
