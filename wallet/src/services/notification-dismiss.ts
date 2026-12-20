// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * A notification answered on one phone leaves the holder's other phones too.
 *
 * Each phone gets its own copy of a push, and iOS clears only the copy that was
 * tapped. So the phone that answers tells privasys.id (POST /push/dismiss), which
 * sends the holder's other phones a silent push carrying the same key; each
 * removes the delivered notification with that key, from the background task
 * (background-tasks.ts) or, when open, from the push listener.
 *
 * The key is a hash of the notification's type and request id: the id itself
 * (a sign-in session, a vault capability) does not travel again.
 *
 * privasys.id's own sign-in push is the exception. Its request id is sealed, and
 * a locked phone cannot open it (its keys stay shut until it is unlocked). So
 * privasys.id gives each phone its own push id for the sign-in, in the clear,
 * and sends each other phone back the ids it was given (`push_id`,
 * dot-separated) rather than the key: a locked phone matches those, and no
 * value in the clear is the same on two of the holder's phones.
 *
 * Apple rations silent pushes, so a phone may not hear in time. The tray sweep
 * the wallet runs when it opens takes away what can no longer be answered.
 */

import { sha256 } from '@/services/crypto';
import { Platform } from 'react-native';

import { bytesToBase64url } from '../utils/encoding';
import { ensurePushToken } from './push-token';

/** The silent push's type. */
export const DISMISS_TYPE = 'notification-dismiss';

const IDP_BASE = process.env['EXPO_PUBLIC_IDP_URL'] || 'https://privasys.id';

/** The field naming the request, by notification type. */
const REQUEST_ID: Record<string, string> = {
    'auth-request': 'sessionId',
    'voucher-request': 'sessionId',
    // privasys.id's own sign-in push: its ref is sealed (services/notified-sign-in).
    'sign-in': 'ref',
    'vault-approval': 'vault_op',
    'vault-approval-batch': 'batch_id',
    'attribute-approval': 'approval',
    'capability-request': 'nonce',
    approval: 'message_id',
    'app-form': 'message_id',
    'app-message': 'message_id',
};

/** Types whose request expires within minutes: their notification is no use
 *  after STALE_AFTER_MS. The longest of them is a capability ask, 15 minutes. */
const SHORT_LIVED = new Set([
    'sign-in',
    'auth-request',
    'voucher-request',
    'vault-approval',
    'vault-approval-batch',
    'attribute-approval',
    'capability-request',
]);
export const STALE_AFTER_MS = 15 * 60 * 1000;

/** A sign-in's lifetime when its push does not say: privasys.id's ceremony
 *  and the relay's request details both last 5 minutes. */
export const SIGN_IN_LIFETIME_MS = 5 * 60 * 1000;
const SIGN_INS = new Set(['sign-in', 'auth-request', 'voucher-request']);

/**
 * When a pushed sign-in expires, in milliseconds. The app that asked chose
 * how long it waits, and its push says when that ends (`expiresAt`, Unix
 * seconds). Without one, or with one that is not a time after the push and
 * within STALE_AFTER_MS of it, the default lifetime from `at`.
 */
export function signInExpiresAt(data: Data, at: number): number {
    const sent = millis(at);
    const raw = data?.expiresAt;
    const secs = typeof raw === 'number' ? raw : typeof raw === 'string' && /^\d{1,12}$/.test(raw) ? Number(raw) : NaN;
    const exp = secs * 1000;
    if (Number.isSafeInteger(secs) && exp > sent - CLOCK_SKEW_MS && exp <= sent + STALE_AFTER_MS) return exp;
    return sent + SIGN_IN_LIFETIME_MS;
}

/** The difference allowed between the sender's clock and this phone's. */
const CLOCK_SKEW_MS = 60 * 1000;

type Data = Record<string, unknown> | undefined | null;

/** The notifications module, loaded when first needed: never on the web, and
 *  not while the wallet is only starting up. */
function notifications(): typeof import('expo-notifications') {
    // eslint-disable-next-line @typescript-eslint/no-require-imports
    return require('expo-notifications');
}

/** The key both phones derive for one notification, or null for one that
 *  names no request (it is then left to the phone it is on). */
export function notificationKey(data: Data): string | null {
    const type = typeof data?.type === 'string' ? data.type : '';
    const field = REQUEST_ID[type];
    const id = field ? data?.[field] : undefined;
    if (typeof id !== 'string' || !id) return null;
    return bytesToBase64url(sha256(new TextEncoder().encode(`privasys-notification\x00${type}\x00${id}`))).slice(0, 22);
}

/** Expo hands a notification's date in seconds on some paths, milliseconds on others. */
function millis(date: number): number {
    return date > 0 && date < 1e12 ? date * 1000 : date;
}

/** Whether a notification delivered at `date` asks for something that has expired. */
export function isStale(data: Data, date: number, now = Date.now()): boolean {
    const type = typeof data?.type === 'string' ? data.type : '';
    const at = millis(date);
    if (!SHORT_LIVED.has(type) || at <= 0) return false;
    if (SIGN_INS.has(type)) return now > signInExpiresAt(data, at);
    return now - at > STALE_AFTER_MS;
}

/**
 * Whether a notification is for a request privasys.id no longer reports open.
 * `open` holds the ids still pending, by notification type; a type it does not
 * list is not judged, so a request it could not be asked about stays.
 */
export function isClosed(data: Data, open: Record<string, Set<string>>): boolean {
    const type = typeof data?.type === 'string' ? data.type : '';
    const ids = open[type];
    const field = REQUEST_ID[type];
    const id = field ? data?.[field] : undefined;
    return !!ids && typeof id === 'string' && !!id && !ids.has(id);
}

/**
 * A notification's key, opening it first when what names its request is
 * sealed: privasys.id's sign-in push carries its ref only inside.
 */
export async function notificationKeyOf(data: Data): Promise<string | null> {
    if (data?.type === 'sign-in' && typeof data.ref !== 'string') {
        // eslint-disable-next-line @typescript-eslint/no-require-imports
        const { openSignInPush } = require('./notified-sign-in') as typeof import('./notified-sign-in');
        const opened = await openSignInPush(data).catch(() => null);
        return opened ? notificationKey({ type: 'sign-in', ref: opened.ref }) : null;
    }
    return notificationKey(data);
}

/** Remove this phone's delivered notifications with `key`. */
export async function dismissHere(key: string): Promise<number> {
    if (Platform.OS === 'web' || !key) return 0;
    const Notifications = notifications();
    const presented = await Notifications.getPresentedNotificationsAsync();
    let n = 0;
    for (const p of presented) {
        if ((await notificationKeyOf(p.request.content.data as Data)) === key) {
            await Notifications.dismissNotificationAsync(p.request.identifier);
            n++;
        }
    }
    return n;
}

/** A push id as privasys.id draws it: 16 bytes, base64url. */
const PUSH_ID = /^[A-Za-z0-9_-]{16,64}$/;
/** A sign-in rings at most twice, so a phone is sent back at most two ids. */
const MAX_PUSH_IDS = 2;

/** The push ids a dismiss names, or none when it names them badly. */
export function dismissPushIds(value: unknown): string[] {
    if (typeof value !== 'string') return [];
    const ids = value.split('.');
    return ids.length <= MAX_PUSH_IDS && ids.every((id) => PUSH_ID.test(id)) ? ids : [];
}

/** Remove this phone's delivered sign-in notifications given any of `ids`:
 *  read from the push in the clear, so it works on a locked phone. */
export async function dismissPushIdsHere(ids: readonly string[]): Promise<number> {
    if (Platform.OS === 'web' || ids.length === 0) return 0;
    const Notifications = notifications();
    const presented = await Notifications.getPresentedNotificationsAsync();
    let n = 0;
    for (const p of presented) {
        const data = p.request.content.data as Data;
        if (data?.type === 'sign-in' && typeof data.push_id === 'string' && ids.includes(data.push_id)) {
            await Notifications.dismissNotificationAsync(p.request.identifier);
            n++;
        }
    }
    return n;
}

/** A dismiss from another phone, as privasys.id sends it: by this phone's own
 *  push ids for a sign-in, otherwise by the key. */
export async function dismissFromPush(data: Data): Promise<number> {
    if (data?.type !== DISMISS_TYPE) return 0;
    if (data.push_id !== undefined) return dismissPushIdsHere(dismissPushIds(data.push_id));
    return typeof data.key === 'string' ? dismissHere(data.key) : 0;
}

/** Requests already answered here, so a tap and the answer that follows it
 *  clear the notification once. */
const answeredKeys = new Set<string>();

/**
 * A notification's request was answered on this phone, by a tap or in the
 * wallet: take its notification off this phone and tell the holder's other
 * phones to do the same. Once per request. Best effort: the others clear it
 * on expiry anyway.
 */
export async function notificationAnswered(data: Data): Promise<void> {
    const key = await notificationKeyOf(data);
    if (!key || answeredKeys.has(key)) return;
    answeredKeys.add(key);
    // Any copy on this phone (the tapped one iOS has already removed).
    await dismissHere(key).catch(() => 0);
    // With no token there is nobody to name the other phones by.
    const pushToken = await ensurePushToken();
    if (!pushToken) return;
    try {
        // Signed by this phone's binding key: a push token alone is not a secret.
        // eslint-disable-next-line @typescript-eslint/no-require-imports
        const { dismissProof } = require('./push-bind') as typeof import('./push-bind');
        const proof = await dismissProof(pushToken, key);
        const res = await fetch(`${IDP_BASE}/push/dismiss`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ push_token: pushToken, key, ...proof }),
        });
        if (!res.ok) console.warn(`[notifications] dismiss elsewhere: ${res.status}`);
    } catch (e) {
        console.warn('[notifications] dismiss elsewhere failed', e);
    }
}

/**
 * A request was answered in the wallet itself, approved or declined: its
 * notification goes, here and on the holder's other phones.
 *
 * A tap already does this. But a request is often answered without its
 * notification ever being tapped (the wallet was open, or was opened from its
 * icon), and its notification then stayed on every device until it expired.
 */
export function requestAnswered(type: string, id: string): void {
    const field = REQUEST_ID[type];
    if (!field || !id) return;
    void notificationAnswered({ type, [field]: id }).catch(() => undefined);
}

/**
 * The number on the app's icon: how many things are waiting on the holder.
 * Set whenever the wallet knows the count, so the icon is right from the
 * moment the wallet has been open; zero clears it.
 */
export async function setAppBadge(count: number): Promise<void> {
    if (Platform.OS === 'web') return;
    try {
        const Notifications = notifications();
        await Notifications.setBadgeCountAsync(Math.max(0, Math.min(99, Math.floor(count))));
    } catch (e) {
        console.warn('[notifications] badge not set', e);
    }
}

/** The data of a push as the background task receives it: Expo's data object,
 *  as a JSON string or under `body`, depending on platform and version. */
export function backgroundPushData(payload: unknown): Data {
    const d = (payload as { data?: Record<string, unknown> } | null)?.data;
    if (!d) return null;
    if (typeof d.dataString === 'string') {
        try {
            return JSON.parse(d.dataString) as Record<string, unknown>;
        } catch {
            return null;
        }
    }
    const body = d.body;
    if (typeof body === 'string') {
        try {
            return JSON.parse(body) as Record<string, unknown>;
        } catch {
            return null;
        }
    }
    if (body && typeof body === 'object') return body as Record<string, unknown>;
    return d;
}
