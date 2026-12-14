// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Sign-ins pushed to this phone are kept for Access until they end or are too
 * old to answer, so another request opening over one never loses it.
 */

jest.mock('react-native', () => ({ Platform: { OS: 'ios' } }));
jest.mock('@/services/push-token', () => ({ ensurePushToken: jest.fn(async () => null) }));

import { SIGN_IN_LIFETIME_MS } from '@/services/notification-dismiss';
import { authRequestPayload } from '@/services/sign-in-push';
import { liveSignIns, signInRequestId, usePendingSignInsStore } from '@/stores/pendingSignIns';
import { HIDDEN_MARK } from '@/utils/hidden-chars';

const signIn = (extra: Record<string, unknown> = {}) => ({
    type: 'auth-request',
    sessionId: 'sess-1',
    rpId: 'privasys.id',
    origin: 'https://privasys.id',
    appHost: 'privasys-drive.apps.privasys.org',
    appName: 'Privasys Drive',
    brokerUrl: 'wss://relay.privasys.org/relay',
    ...extra,
});

const store = () => usePendingSignInsStore.getState();

beforeEach(() => store().clearAll());

describe('A pushed sign-in', () => {
    it('is kept with the payload it opens and the app name', () => {
        const data = signIn();
        expect(store().remember(data, authRequestPayload(data), 1_000)).toBe('sess-1');
        const [kept] = store().pending;
        expect(kept.appLabel).toBe('Privasys Drive');
        expect(JSON.parse(kept.payload).sessionId).toBe('sess-1');
    });

    it('is kept once, however often it is heard of', () => {
        const data = signIn();
        store().remember(data, authRequestPayload(data), 1_000);
        store().remember(data, authRequestPayload(data), 2_000);
        expect(store().pending).toHaveLength(1);
    });

    it('is forgotten when it ends', () => {
        const data = signIn();
        store().remember(data, authRequestPayload(data));
        store().forget('sess-1');
        expect(store().pending).toHaveLength(0);
    });

    it('is not kept without what its screen needs', () => {
        const data = signIn({ origin: undefined });
        expect(store().remember(data, authRequestPayload(data))).toBeNull();
        expect(store().pending).toHaveLength(0);
    });

    it('is named by its host, marked, when the pushed name hides characters', () => {
        const data = signIn({ appName: '‮evird sysavirP‬' });
        store().remember(data, authRequestPayload(data));
        expect(store().pending[0].appLabel).toBe(`${HIDDEN_MARK}privasys-drive.apps.privasys.org`);
    });

    it('takes a tray date in seconds as well as milliseconds', () => {
        const data = signIn();
        store().remember(data, authRequestPayload(data), 1_800_000_000);
        expect(store().pending[0].at).toBe(1_800_000_000_000);
    });
});

describe('Access shows', () => {
    it('only the sign-ins still young enough to answer, newest first', () => {
        const now = 1_800_000_000_000;
        const a = signIn({ sessionId: 'old' });
        const b = signIn({ sessionId: 'older-but-live' });
        const c = signIn({ sessionId: 'new' });
        store().remember(a, authRequestPayload(a), now - SIGN_IN_LIFETIME_MS - 1);
        store().remember(b, authRequestPayload(b), now - 60_000);
        store().remember(c, authRequestPayload(c), now - 1_000);
        expect(liveSignIns(store().pending, now).map((s) => s.id)).toEqual(['new', 'older-but-live']);
    });
});

describe('The request id', () => {
    it('is the session id of a sign-in and the sid of a session extension', () => {
        expect(signInRequestId({ type: 'auth-request', sessionId: 's' })).toBe('s');
        expect(signInRequestId({ type: 'voucher-request', sid: 'v' })).toBe('v');
        expect(signInRequestId({ type: 'vault-approval', vault_op: 'x' })).toBeNull();
    });
});

describe('Five minutes', () => {
    const now = 1_800_000_000_000;
    const minutes = (m: number) => now - m * 60_000;

    it('is how long Access shows a sign-in', () => {
        const live = signIn({ sessionId: 'four' });
        const gone = signIn({ sessionId: 'six' });
        store().remember(live, authRequestPayload(live), minutes(4));
        store().remember(gone, authRequestPayload(gone), minutes(6));
        expect(liveSignIns(store().pending, now).map((s) => s.id)).toEqual(['four']);
    });

    it("is how long a sign-in's notification stays in the tray, while other requests keep theirs", () => {
        const { isStale } = jest.requireActual('@/services/notification-dismiss') as typeof import('@/services/notification-dismiss');
        expect(isStale({ type: 'auth-request' }, minutes(6), now)).toBe(true);
        expect(isStale({ type: 'voucher-request' }, minutes(6), now)).toBe(true);
        expect(isStale({ type: 'auth-request' }, minutes(4), now)).toBe(false);
        expect(isStale({ type: 'vault-approval' }, minutes(6), now)).toBe(false);
        expect(isStale({ type: 'capability-request' }, minutes(16), now)).toBe(true);
    });
});

describe("The app's own expiry", () => {
    const now = 1_800_000_000_000;
    const { isStale, signInExpiresAt } = jest.requireActual('@/services/notification-dismiss') as typeof import('@/services/notification-dismiss');

    it('is used when the push carries it, a minute as well as ten', () => {
        const sent = now - 90_000;
        const oneMinute = signIn({ sessionId: 'short', expiresAt: String((sent + 60_000) / 1000) });
        const tenMinutes = signIn({ sessionId: 'long', expiresAt: String((sent + 600_000) / 1000) });
        store().remember(oneMinute, authRequestPayload(oneMinute), sent);
        store().remember(tenMinutes, authRequestPayload(tenMinutes), sent);
        expect(liveSignIns(store().pending, now).map((s) => s.id)).toEqual(['long']);
        expect(isStale(oneMinute, sent, now)).toBe(true);
        expect(isStale(tenMinutes, sent, now)).toBe(false);
    });

    it('falls back to five minutes without one, or with one that is not a time after the push', () => {
        const sent = now;
        expect(signInExpiresAt({ type: 'auth-request' }, sent)).toBe(sent + 5 * 60_000);
        expect(signInExpiresAt({ type: 'auth-request', expiresAt: 'soon' }, sent)).toBe(sent + 5 * 60_000);
        expect(signInExpiresAt({ type: 'auth-request', expiresAt: String((sent - 3_600_000) / 1000) }, sent)).toBe(sent + 5 * 60_000);
    });

    it('is never later than fifteen minutes after the push', () => {
        const sent = now;
        expect(signInExpiresAt({ type: 'auth-request', expiresAt: String((sent + 3_600_000) / 1000) }, sent)).toBe(sent + 5 * 60_000);
        expect(signInExpiresAt({ type: 'auth-request', expiresAt: (sent + 900_000) / 1000 }, sent)).toBe(sent + 900_000);
    });
});
