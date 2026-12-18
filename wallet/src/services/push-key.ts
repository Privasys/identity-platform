// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * This phone's push keys (wallet E2): one static X-Wing key per identity,
 * kept by the native module (the private key never reaches JavaScript), whose
 * public key is registered with privasys.id beside the push token. privasys.id
 * seals each push payload and each waiting message's copy for this phone to
 * it (idp/internal/pushseal): info privasys-notify/v2, associated data
 * type ‖ 0 ‖ user id ‖ 0 ‖ device tag ‖ 0 ‖ message id.
 *
 * A key lives until it is replaced (the Replace key button), the identity is
 * removed from the wallet, or the wallet is wiped. A replacement registers
 * the new key first and only then retires the old one, which still opens for
 * a week what was already on its way. Design: .operations
 * plans/wallet-xwing-pairing-push.md, draft 5; HPKE profile section 10.
 */

import { xwing } from '@/services/crypto';
import { openSealedNotification } from '@/services/notify-seal';
import { base64urlToBytes, bytesToBase64url } from '@/utils/encoding';
import * as SecureStore from '@/utils/storage';

const CURRENT_KEY = 'push-xwing-keys.v1';
const RETIRED_KEY = 'push-xwing-retired.v1';
/** How long a replaced key still opens what was already sealed to it. */
const RETIRED_FOR_MS = 7 * 24 * 60 * 60 * 1000;
const INFO = new TextEncoder().encode('privasys-notify/v2');

interface PushKey {
    handle: string;
    /** base64url, 1216 bytes. */
    pk: string;
}
interface RetiredKey extends PushKey {
    userId: string;
    until: number;
}

async function readJson<T>(key: string, fallback: T): Promise<T> {
    try {
        const raw = await SecureStore.getItemAsync(key);
        return raw ? (JSON.parse(raw) as T) : fallback;
    } catch {
        return fallback;
    }
}

async function current(): Promise<Record<string, PushKey>> {
    return readJson<Record<string, PushKey>>(CURRENT_KEY, {});
}

async function retired(): Promise<RetiredKey[]> {
    return readJson<RetiredKey[]>(RETIRED_KEY, []);
}

function forgetQuietly(handle: string): void {
    try {
        xwing.forget(handle);
    } catch {
        /* gone already */
    }
}

// One change at a time: two registrations at start-up must not both make a
// key for the same identity.
let queue: Promise<unknown> = Promise.resolve();
function serial<T>(f: () => Promise<T>): Promise<T> {
    const next = queue.then(f, f);
    queue = next.catch(() => undefined);
    return next;
}

let started: Promise<void> | null = null;
/** Once per process, before any key is used: see startPushKeys. A second
 *  restore (JavaScript restarting without the process) is harmless: the
 *  native module keeps what it holds. */
function ready(): Promise<void> {
    if (!started) {
        started = startPushKeys();
        watchRemovals();
    }
    return started;
}

/** The privasys.id identities a credential list holds. */
function identityIds(creds: { origin?: string; userHandle?: string }[]): Set<string> {
    // eslint-disable-next-line @typescript-eslint/no-require-imports
    const { IDP_HOST, serverIdOf } = require('@/services/identities') as typeof import('@/services/identities');
    const ids = new Set<string>();
    for (const c of creds) {
        if (c.origin !== IDP_HOST || !c.userHandle) continue;
        try {
            ids.add(serverIdOf(c as Parameters<typeof serverIdOf>[0]));
        } catch {
            /* not one of ours */
        }
    }
    return ids;
}

/** When the last credential of an identity leaves the wallet, its push keys
 *  go too. Only a removal does this, never a list that is still loading. */
function watchRemovals(): void {
    // Loaded here, so this module stays importable without the stores.
    // eslint-disable-next-line @typescript-eslint/no-require-imports
    const { useAuthStore } = require('@/stores/auth') as typeof import('@/stores/auth');
    useAuthStore.subscribe((state, prev) => {
        if (state.credentials === prev.credentials) return;
        const now = identityIds(state.credentials);
        for (const id of identityIds(prev.credentials)) {
            if (!now.has(id)) void forgetPushKey(id);
        }
    });
}

/** The kept keys back into the native module, and the retired keys past
 *  their week forgotten. */
async function startPushKeys(): Promise<void> {
    try {
        xwing.restore();
    } catch (e) {
        console.warn('[push-key] restore failed', e);
    }
    await serial(async () => {
        const now = Date.now();
        const keep: RetiredKey[] = [];
        for (const r of await retired()) {
            if (r.until > now) keep.push(r);
            else forgetQuietly(r.handle);
        }
        await SecureStore.setItemAsync(RETIRED_KEY, JSON.stringify(keep));
    });
}

/** This identity's push key on this phone (base64url), made on first use. */
export async function pushPublicKeyFor(userId: string): Promise<string> {
    await ready();
    return serial(async () => {
        const keys = await current();
        const have = keys[userId];
        if (have) return have.pk;
        const k = xwing.newPushKey();
        keys[userId] = { handle: k.handle, pk: bytesToBase64url(k.pk) };
        try {
            await SecureStore.setItemAsync(CURRENT_KEY, JSON.stringify(keys));
        } catch (e) {
            // Not recorded, so never used: the native copy goes too.
            forgetQuietly(k.handle);
            throw e;
        }
        return keys[userId].pk;
    });
}

/**
 * Replace this identity's push key: a new key, registered through `register`
 * (the push-token registration with that identity's session); only once
 * privasys.id has it is the old one retired. A failed registration keeps the
 * old key and forgets the new one.
 */
export async function replacePushKey(userId: string, register: (pubB64: string) => Promise<void>): Promise<void> {
    await ready();
    return serial(async () => {
        const k = xwing.newPushKey();
        const pub = bytesToBase64url(k.pk);
        try {
            await register(pub);
        } catch (e) {
            forgetQuietly(k.handle);
            throw e;
        }
        const keys = await current();
        const old = keys[userId];
        keys[userId] = { handle: k.handle, pk: pub };
        await SecureStore.setItemAsync(CURRENT_KEY, JSON.stringify(keys));
        if (old) {
            const r = await retired();
            r.push({ ...old, userId, until: Date.now() + RETIRED_FOR_MS });
            await SecureStore.setItemAsync(RETIRED_KEY, JSON.stringify(r));
        }
    });
}

/** The identity was removed from the wallet: its keys go. */
export async function forgetPushKey(userId: string): Promise<void> {
    await ready();
    return serial(async () => {
        const keys = await current();
        if (keys[userId]) forgetQuietly(keys[userId].handle);
        delete keys[userId];
        await SecureStore.setItemAsync(CURRENT_KEY, JSON.stringify(keys));
        const r = await retired();
        for (const k of r) if (k.userId === userId) forgetQuietly(k.handle);
        await SecureStore.setItemAsync(RETIRED_KEY, JSON.stringify(r.filter((k) => k.userId !== userId)));
    });
}

/** Clear All Data: every push key goes. */
export async function clearPushKeys(): Promise<void> {
    await ready();
    for (const k of Object.values(await current())) forgetQuietly(k.handle);
    for (const k of await retired()) forgetQuietly(k.handle);
    await SecureStore.deleteItemAsync(CURRENT_KEY);
    await SecureStore.deleteItemAsync(RETIRED_KEY);
}

/** The associated data privasys.id binds a payload to (idp/internal/pushseal). */
export function pushAad(type: string, userId: string, deviceTag: string, messageId: string): Uint8Array {
    return new TextEncoder().encode(`${type}\0${userId}\0${deviceTag}\0${messageId}`);
}

/**
 * Open a payload sealed to one of this phone's push keys (a push's
 * sealed_v2, or a waiting message's), for the message `messageId`. The push
 * does not say which identity it is for, so each identity's key is tried, its
 * retired keys included. Returns the parsed JSON object, or null.
 */
export async function openPushPayload(
    sealedB64: string,
    type: string,
    messageId: string,
): Promise<Record<string, unknown> | null> {
    return (await openPushPayloadAs(sealedB64, type, messageId))?.payload ?? null;
}

/** As openPushPayload, with the identity whose key opened it: the one the push is for. */
export async function openPushPayloadAs(
    sealedB64: string,
    type: string,
    messageId: string,
): Promise<{ payload: Record<string, unknown>; userId: string } | null> {
    await ready();
    let sealed: Uint8Array;
    try {
        sealed = base64urlToBytes(sealedB64);
    } catch {
        return null;
    }
    const candidates: { userId: string; handle: string }[] = [];
    for (const [userId, k] of Object.entries(await current())) candidates.push({ userId, handle: k.handle });
    for (const k of await retired()) candidates.push({ userId: k.userId, handle: k.handle });
    for (const c of candidates) {
        let tag: string;
        try {
            // Loaded here, so this module stays importable without the device store.
            // eslint-disable-next-line @typescript-eslint/no-require-imports
            const { myDeviceTag } = require('@/services/devices') as typeof import('@/services/devices');
            tag = await myDeviceTag(c.userId);
        } catch {
            continue;
        }
        try {
            const pt = xwing.open(c.handle, sealed, INFO, pushAad(type, c.userId, tag, messageId));
            return { payload: JSON.parse(new TextDecoder().decode(pt)) as Record<string, unknown>, userId: c.userId };
        } catch {
            /* not this identity's key */
        }
    }
    console.warn('[push-key] no push key on this phone opens the payload');
    return null;
}

/**
 * A push's payload, whichever way it came: sealed_v2 (this phone's X-Wing
 * key, bound to push_id) when privasys.id holds a push key of this phone,
 * otherwise sealed (the identity's X25519 key, from older privasys.id or
 * before this phone registered its key). Null when there is none, or it does
 * not open here.
 */
export async function openPushData(data: Record<string, unknown>, type: string): Promise<Record<string, unknown> | null> {
    const v2 = typeof data.sealed_v2 === 'string' ? data.sealed_v2 : '';
    const pushId = typeof data.push_id === 'string' ? data.push_id : '';
    if (v2 && pushId) return openPushPayload(v2, type, pushId);
    const sealed = typeof data.sealed === 'string' ? data.sealed : '';
    if (!sealed) return null;
    return openSealedNotification(sealed, type);
}
