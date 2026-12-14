// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Sign-ins pushed to this phone are kept for Access until they end or are too
 * old to answer, so another request opening over one never loses it.
 */

jest.mock('react-native', () => ({ Platform: { OS: 'ios' } }));
jest.mock('@/services/push-token', () => ({ ensurePushToken: jest.fn(async () => null) }));

import { STALE_AFTER_MS } from '@/services/notification-dismiss';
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
        store().remember(a, authRequestPayload(a), now - STALE_AFTER_MS - 1);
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
