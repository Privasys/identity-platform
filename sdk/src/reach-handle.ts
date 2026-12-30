// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

/** A reach handle: what privasys.id gives a wallet for this browser and
 *  site (`prh1.` and 22 base64url characters). It reaches every phone of
 *  the identity it names, for this site only. */
export function isReachHandle(v: unknown): v is string {
    return typeof v === 'string' && /^prh1\.[A-Za-z0-9_-]{16,64}$/.test(v);
}

/** A browser handle: privasys.id's entry for an account in the list every
 *  site of this browser shares (`prb1.` and 22 base64url characters). It
 *  reaches every phone of the account for a sign-in of any site, so it is
 *  kept in privasys.id's own unpartitioned storage only, held in memory for
 *  the one notification of a first visit, and never written to a site's
 *  storage, posted to a page or sent to the relay. */
export function isBrowserHandle(v: unknown): v is string {
    return typeof v === 'string' && /^prb1\.[A-Za-z0-9_-]{16,64}$/.test(v);
}

/** Whether v is rung through privasys.id's /session/notify. */
export function isNotifyHandle(v: unknown): v is string {
    return isReachHandle(v) || isBrowserHandle(v);
}

/** What a site's storage may keep of v: v itself, but never a browser
 *  handle or anything shaped like the start of one. */
export function forSiteStorage(v: string | undefined): string | undefined {
    return typeof v === 'string' && v.startsWith('prb1.') ? undefined : v;
}

/** Whether v may go to the relay's /notify: a phone's own push token. A
 *  reach handle or a browser handle, or anything shaped like the start of
 *  one, is for privasys.id's /session/notify only and is never sent to the
 *  relay. */
export function isRelayToken(v: unknown): v is string {
    return typeof v === 'string' && v !== '' && !v.startsWith('prh1.') && !v.startsWith('prb1.');
}

/** The phone token an app approval is pushed to: the one kept for it, or the
 *  sign-in token of a session that holds a phone's own (stored before the two
 *  were kept apart, or by a wallet that mints no handle). Undefined when the
 *  session holds only a handle: a new sign-in gives one. */
export function approvalTokenOf(s: { approvalToken?: string; pushToken?: string }): string | undefined {
    return [s.approvalToken, s.pushToken].find(isRelayToken);
}
