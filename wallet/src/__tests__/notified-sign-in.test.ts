// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * A sign-in privasys.id notified every phone of the identity about: the push
 * opens to a ref and the identity whose key opened it; the request is fetched
 * with this phone's proof; the wallet signs in as that identity only, which a
 * scanned code cannot change; and the reach handle is asked for only with a
 * session that is privasys.id's own.
 */

let mockXwing: { payload: Record<string, unknown>; userId: string } | null = null;
let mockX25519: { payload: Record<string, unknown>; userId: string } | null = null;
jest.mock('@/services/push-key', () => ({
    openPushPayloadAs: jest.fn(async () => mockXwing),
}));
jest.mock('@/services/notify-seal', () => ({
    openSealedNotificationAs: jest.fn(async () => mockX25519),
}));
const mockEnsurePushToken = jest.fn(async () => 'ExponentPushToken[abc]' as string | null);
jest.mock('@/services/push-token', () => ({
    // A wallet started by the tap does not hold its token yet: it is read from the system.
    getPushToken: () => null,
    ensurePushToken: () => mockEnsurePushToken(),
}));
jest.mock('@/services/push-bind', () => ({
    signInRequestProof: jest.fn(async (token: string, ref: string) => `1700000000.sig-${token}-${ref}`),
}));
jest.mock('@/services/idp-host', () => ({ IDP_URL: 'https://privasys.id' }));
jest.mock('@/services/descriptor', () => ({ DEFAULT_RELAY_HOST: 'relay.privasys.org' }));

import { mintReachHandle, notifiedPayload, openSignInPush } from '@/services/notified-sign-in';
import { clearNotified, credentialForSignIn, notifiedIdentity, notifiedRequestHeaders } from '@/services/notified-sign-in-state';

const REF = 'sess_0123456789abcdef';
const ALICE = 'user-alice';
const relay = {
    origin: 'https://shop.example',
    sessionId: REF,
    rpId: 'privasys.id',
    brokerUrl: 'wss://relay.privasys.org/relay',
};

const calls: { url: string; init: RequestInit }[] = [];
let answers: { status: number; body: unknown }[] = [];
beforeEach(() => {
    clearNotified();
    mockXwing = null;
    mockX25519 = null;
    calls.length = 0;
    answers = [];
    (globalThis as { fetch: unknown }).fetch = jest.fn(async (url: string, init: RequestInit = {}) => {
        calls.push({ url, init });
        const a = answers.shift() ?? { status: 500, body: null };
        return { status: a.status, ok: a.status >= 200 && a.status < 300, json: async () => a.body };
    });
});

const signInPush = { type: 'sign-in', sealed_v2: 'c2VhbGVk', push_id: 'p1' };

describe('opening a sign-in push', () => {
    it('gives the ref and the identity whose key opened it, and remembers them', async () => {
        mockXwing = { payload: { v: 1, type: 'sign-in', ref: REF, exp: 1700000300 }, userId: ALICE };
        await expect(openSignInPush(signInPush)).resolves.toEqual({ ref: REF, exp: 1700000300, userId: ALICE });
        expect(notifiedIdentity(REF)).toBe(ALICE);
    });

    it('opens the X25519 form too', async () => {
        mockX25519 = { payload: { v: 1, type: 'sign-in', ref: REF, exp: 1 }, userId: ALICE };
        await expect(openSignInPush({ type: 'sign-in', sealed: 'c2VhbGVk' })).resolves.toMatchObject({ ref: REF, userId: ALICE });
    });

    it.each([
        ['another type', { v: 1, type: 'approval', ref: REF }],
        ['another version', { v: 2, type: 'sign-in', ref: REF }],
        ['a ref that is not plain', { v: 1, type: 'sign-in', ref: 'a/b?c' }],
    ])('refuses %s inside', async (_what, payload) => {
        mockXwing = { payload, userId: ALICE };
        await expect(openSignInPush(signInPush)).resolves.toBeNull();
        expect(notifiedIdentity(REF)).toBeNull();
    });

    it('refuses one only the main account’s key opens: it names no identity', async () => {
        mockX25519 = { payload: { v: 1, type: 'sign-in', ref: REF }, userId: '' };
        await expect(openSignInPush({ type: 'sign-in', sealed: 'c2VhbGVk' })).resolves.toBeNull();
    });

    it('opens nothing for a push of another type', async () => {
        await expect(openSignInPush({ type: 'auth-request', sessionId: REF })).resolves.toBeNull();
    });
});

describe('fetching the notified request', () => {
    beforeEach(async () => {
        mockXwing = { payload: { v: 1, type: 'sign-in', ref: REF, exp: 1 }, userId: ALICE };
        await openSignInPush(signInPush);
    });

    it('sends this phone’s token and proof, and connects from the relay privasys.id holds', async () => {
        answers = [{ status: 200, body: { session_id: REF, relay } }];
        const payload = JSON.parse((await notifiedPayload({ ref: REF, exp: 1, userId: ALICE }))!);
        expect(calls[0].url).toBe(`https://privasys.id/session/request?session_id=${REF}`);
        expect(calls[0].init.headers).toEqual({
            'X-Privasys-Push-Token': 'ExponentPushToken[abc]',
            'X-Privasys-Push-Proof': `1700000000.sig-ExponentPushToken[abc]-${REF}`,
        });
        expect(payload).toMatchObject({ sessionId: REF, rpId: 'privasys.id', origin: 'https://shop.example' });
        // The identity is never in the payload.
        expect(JSON.stringify(payload)).not.toContain(ALICE);
    });

    it('is nothing when privasys.id does not answer it to this phone (another identity, answered, over)', async () => {
        answers = [{ status: 404, body: null }];
        await expect(notifiedPayload({ ref: REF, exp: 1, userId: ALICE })).resolves.toBeNull();
    });

    it('refuses a relay naming another session', async () => {
        answers = [{ status: 200, body: { session_id: REF, relay: { ...relay, sessionId: 'sess_other_0000000' } } }];
        await expect(notifiedPayload({ ref: REF, exp: 1, userId: ALICE })).resolves.toBeNull();
    });

    it('adds no proof to a request this phone was not notified of', async () => {
        await expect(notifiedRequestHeaders('sess_scanned_000000')).resolves.toEqual({});
    });

    it('adds no proof when the system gives no push token', async () => {
        mockEnsurePushToken.mockResolvedValueOnce(null);
        await openSignInPush(signInPush);
        await expect(notifiedRequestHeaders(REF)).resolves.toEqual({});
    });
});

describe('the passkey a sign-in runs with', () => {
    type C = { rpId: string; userHandle?: string; id: string };
    const creds: C[] = [
        { rpId: 'privasys.id', userHandle: 'bob', id: 'bob' },
        { rpId: 'privasys.id', userHandle: ALICE, id: ALICE },
        { rpId: 'other.example', userHandle: ALICE, id: ALICE },
    ];
    const idOf = (c: C) => c.userHandle!;
    const chosen = () => creds[0]; // the holder chose Bob's for privasys.id

    it('is the notified identity’s only, whatever the holder chose', async () => {
        mockXwing = { payload: { v: 1, type: 'sign-in', ref: REF }, userId: ALICE };
        await openSignInPush(signInPush);
        expect(credentialForSignIn(creds, { rpId: 'privasys.id', sessionId: REF }, idOf, chosen)).toBe(creds[1]);
    });

    it('is none when this phone does not hold the notified identity there: never another identity', async () => {
        mockXwing = { payload: { v: 1, type: 'sign-in', ref: REF }, userId: 'user-carol' };
        await openSignInPush(signInPush);
        expect(credentialForSignIn(creds, { rpId: 'privasys.id', sessionId: REF }, idOf, chosen)).toBeUndefined();
    });

    it('is the holder’s choice for a sign-in not notified, whatever a code says', () => {
        expect(credentialForSignIn(creds, { rpId: 'privasys.id', sessionId: 'sess_scanned_000000' }, idOf, chosen)).toBe(creds[0]);
    });
});

describe('the reach handle', () => {
    it('is asked for with the sign-in’s session and ref, and kept only in its shape', async () => {
        const handle = 'prh1.' + 'A'.repeat(43);
        answers = [{ status: 200, body: { handle } }];
        await expect(mintReachHandle('idp-session', REF)).resolves.toBe(handle);
        expect(calls[0].url).toBe('https://privasys.id/wallet/reach-handle');
        expect(calls[0].init).toMatchObject({ method: 'POST', body: JSON.stringify({ session_id: REF }) });
        expect(calls[0].init.headers).toMatchObject({ Authorization: 'Bearer wallet:idp-session' });
    });

    it.each([
        [{ status: 404, body: null }],
        [{ status: 200, body: { handle: 'not-a-handle' } }],
        [{ status: 200, body: { handle: 'prh1.bad handle with spaces and more' } }],
    ])('is none otherwise', async (a) => {
        answers = [a];
        await expect(mintReachHandle('idp-session', REF)).resolves.toBeNull();
    });
});
