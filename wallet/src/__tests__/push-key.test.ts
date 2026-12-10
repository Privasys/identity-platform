// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * This phone's push keys (wallet E2): one per identity, made once; a
 * replacement registers the new key before the old one is retired, and a
 * failed one keeps the old key; a payload opens only for the identity, phone
 * and message it was sealed for. X-Wing itself runs in the native module
 * (checked there against the profile's vector); a stand-in here records what
 * the wallet hands it.
 */

// Refuses the names expo-secure-store refuses on the phone.
const mockStorage = new Map<string, string>();
const mockName = (k: string) => {
    if (!/^[A-Za-z0-9._-]+$/.test(k)) throw new Error('Invalid key provided to SecureStore.');
    return k;
};
let mockFailWrites = false;
jest.mock('@/utils/storage', () => ({
    getItemAsync: jest.fn(async (k: string) => mockStorage.get(mockName(k)) ?? null),
    setItemAsync: jest.fn(async (k: string, v: string) => {
        if (mockFailWrites) throw new Error('keychain write failed');
        mockStorage.set(mockName(k), v);
    }),
    deleteItemAsync: jest.fn(async (k: string) => void mockStorage.delete(mockName(k))),
}));
jest.mock('@/services/devices', () => ({ myDeviceTag: jest.fn(async (userId: string) => `tag-of-${userId}`) }));
jest.mock('@/services/identities', () => ({ IDP_HOST: 'privasys.id', serverIdOf: (c: { userHandle: string }) => c.userHandle }));
jest.mock('@/stores/auth', () => {
    const listeners: ((s: unknown, p: unknown) => void)[] = [];
    return {
        useAuthStore: { subscribe: (f: (s: unknown, p: unknown) => void) => void listeners.push(f) },
        mockEmit: (s: unknown, p: unknown) => listeners.forEach((f) => f(s, p)),
    };
});
jest.mock('@/services/notify-seal', () => ({ openSealedNotification: jest.fn(async () => ({ via: 'x25519' })) }));

// The stand-in native X-Wing: a key opens what was sealed to its handle with
// exactly the label and associated data used to seal it.
const mockKeys = new Map<string, { pk: Uint8Array; sealed: Map<string, string> }>();
const mockForgotten: string[] = [];
let mockCounter = 0;
jest.mock('@/services/crypto', () => ({
    xwing: {
        newPushKey: jest.fn(() => {
            const handle = `h${++mockCounter}`;
            const pk = new Uint8Array(1216).fill(mockCounter);
            mockKeys.set(handle, { pk, sealed: new Map() });
            return { handle, pk };
        }),
        restore: jest.fn(() => 0),
        forget: jest.fn((h: string) => {
            mockForgotten.push(h);
            mockKeys.delete(h);
        }),
        open: jest.fn((handle: string, sealed: Uint8Array, info: Uint8Array, aad: Uint8Array) => {
            const k = mockKeys.get(handle);
            const want = k?.sealed.get(new TextDecoder().decode(sealed));
            const got = `${new TextDecoder().decode(info)}|${new TextDecoder().decode(aad)}`;
            if (!want || want !== got) throw new Error('decryption failed');
            return new TextEncoder().encode('{"ok":true}');
        }),
    },
}));

import { xwing } from '@/services/crypto';
import {
    clearPushKeys,
    forgetPushKey,
    openPushData,
    openPushPayload,
    pushAad,
    pushPublicKeyFor,
    replacePushKey,
} from '@/services/push-key';
import { bytesToBase64url } from '@/utils/encoding';

/** What privasys.id would send: a payload sealed to `handle` for this message. */
function sealFor(handle: string, type: string, userId: string, messageId: string): string {
    const token = `sealed-${handle}-${messageId}`;
    mockKeys.get(handle)!.sealed.set(token, `privasys-notify/v2|${new TextDecoder().decode(pushAad(type, userId, `tag-of-${userId}`, messageId))}`);
    return bytesToBase64url(new TextEncoder().encode(token));
}

function handleOf(pk: string): string {
    for (const [h, k] of mockKeys) if (bytesToBase64url(k.pk) === pk) return h;
    throw new Error('no such key');
}

beforeEach(async () => {
    await clearPushKeys();
    mockStorage.clear();
    mockKeys.clear();
    mockForgotten.length = 0;
    jest.clearAllMocks();
});

describe('push keys', () => {
    it('makes one key per identity, once, and the private key never comes here', async () => {
        const a1 = await pushPublicKeyFor('alice');
        const a2 = await pushPublicKeyFor('alice');
        const b = await pushPublicKeyFor('bob');
        expect(a1).toBe(a2);
        expect(b).not.toBe(a1);
        expect(xwing.newPushKey).toHaveBeenCalledTimes(2);
        expect(mockStorage.get('push-xwing-keys.v1')).not.toMatch(/"sk"/);
    });

    it('forgets a new key it could not record, and makes one again next time', async () => {
        mockFailWrites = true;
        await expect(pushPublicKeyFor('alice')).rejects.toThrow('keychain write failed');
        mockFailWrites = false;
        expect(mockForgotten).toEqual(['h' + String(mockCounter)]);
        const pk = await pushPublicKeyFor('alice');
        expect(handleOf(pk)).toBe('h' + String(mockCounter));
    });

    it('opens a payload only for the identity, phone and message it was sealed for', async () => {
        const h = handleOf(await pushPublicKeyFor('alice'));
        const sealed = sealFor(h, 'app-message', 'alice', 'm1');
        expect(await openPushPayload(sealed, 'app-message', 'm1')).toEqual({ ok: true });
        expect(await openPushPayload(sealed, 'app-message', 'm2')).toBeNull();
        expect(await openPushPayload(sealed, 'share-request', 'm1')).toBeNull();
    });

    it('registers a replacement before retiring the old key, which still opens what was on its way', async () => {
        const old = handleOf(await pushPublicKeyFor('alice'));
        const inFlight = sealFor(old, 'app-message', 'alice', 'm1');
        const order: string[] = [];
        await replacePushKey('alice', async (pub) => {
            order.push(`register ${handleOf(pub)}`);
            expect(mockForgotten).toEqual([]);
        });
        const now = handleOf(await pushPublicKeyFor('alice'));
        expect(now).not.toBe(old);
        expect(order).toEqual([`register ${now}`]);
        // The old key is retired, not forgotten: a push sealed to it opens.
        expect(mockForgotten).toEqual([]);
        expect(await openPushPayload(inFlight, 'app-message', 'm1')).toEqual({ ok: true });
        expect(await openPushPayload(sealFor(now, 'app-message', 'alice', 'm2'), 'app-message', 'm2')).toEqual({ ok: true });
    });

    it('keeps the old key when privasys.id refuses the new one', async () => {
        const old = await pushPublicKeyFor('alice');
        await expect(
            replacePushKey('alice', async () => {
                throw new Error('403');
            }),
        ).rejects.toThrow('403');
        expect(await pushPublicKeyFor('alice')).toBe(old);
        expect(mockForgotten).toHaveLength(1); // the new key, never registered
        expect(mockForgotten[0]).not.toBe(handleOf(old));
    });

    it('forgets an identity\'s keys, retired ones included', async () => {
        const old = handleOf(await pushPublicKeyFor('alice'));
        await replacePushKey('alice', async () => undefined);
        const now = handleOf(await pushPublicKeyFor('alice'));
        const bob = handleOf(await pushPublicKeyFor('bob'));
        await forgetPushKey('alice');
        expect(mockForgotten.sort()).toEqual([now, old].sort());
        expect(mockKeys.has(bob)).toBe(true);
    });

    it('uses the X-Wing copy of a push when there is one, and the X25519 copy otherwise', async () => {
        const h = handleOf(await pushPublicKeyFor('alice'));
        const v2 = sealFor(h, 'share-request', 'alice', 'p1');
        expect(await openPushData({ sealed_v2: v2, push_id: 'p1', sealed: 'old' }, 'share-request')).toEqual({ ok: true });
        expect(await openPushData({ sealed: 'old' }, 'share-request')).toEqual({ via: 'x25519' });
        expect(await openPushData({}, 'share-request')).toBeNull();
        // A v2 copy without its push id is not opened.
        expect(await openPushData({ sealed_v2: v2 }, 'share-request')).toBeNull();
    });

    it("forgets an identity's keys when its last credential leaves the wallet", async () => {
        const h = handleOf(await pushPublicKeyFor('carol'));
        // eslint-disable-next-line @typescript-eslint/no-require-imports
        const { mockEmit } = require('@/stores/auth') as { mockEmit: (s: unknown, p: unknown) => void };
        const cred = { origin: 'privasys.id', userHandle: 'carol' };
        mockEmit({ credentials: [cred] }, { credentials: [] }); // added: nothing goes
        await pushPublicKeyFor('carol');
        expect(mockForgotten).not.toContain(h);
        mockEmit({ credentials: [] }, { credentials: [cred] });
        await new Promise((r) => setTimeout(r, 0));
        await pushPublicKeyFor('dave'); // waits for the queue
        expect(mockForgotten).toContain(h);
    });
});
