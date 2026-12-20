// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * A sign-in privasys.id notified every phone about, signed in here without a
 * tap on its notification (from Access, or with the wallet open): the
 * notification leaves the holder's other phones too.
 */

jest.mock('react-native', () => ({ Platform: { OS: 'ios' } }));
jest.mock('@/services/push-token', () => ({ ensurePushToken: jest.fn(async () => null) }));
const mockRequestAnswered = jest.fn();
jest.mock('@/services/notification-dismiss', () => ({
    ...jest.requireActual('@/services/notification-dismiss'),
    requestAnswered: (...a: unknown[]) => mockRequestAnswered(...a),
}));

import { authRequestPayload } from '@/services/sign-in-push';
import { usePendingSignInsStore } from '@/stores/pendingSignIns';

const signIn = { type: 'auth-request', sessionId: 'ref-1', rpId: 'privasys.id', appHost: 'example.org', origin: 'https://example.org', brokerUrl: 'wss://relay.privasys.org/relay' };
const store = () => usePendingSignInsStore.getState();

beforeEach(() => {
    store().clearAll();
    mockRequestAnswered.mockReset();
});

describe('A pending sign-in that ends signed in', () => {
    it('clears the notification elsewhere when privasys.id notified every phone', () => {
        store().remember(signIn, authRequestPayload(signIn), 1_000, true);
        store().signedIn('ref-1');
        expect(mockRequestAnswered).toHaveBeenCalledWith('sign-in', 'ref-1');
        expect(store().pending).toEqual([]);
    });

    it('sends nothing for a sign-in pushed by the relay to this phone alone', () => {
        store().remember(signIn, authRequestPayload(signIn), 1_000);
        store().signedIn('ref-1');
        expect(mockRequestAnswered).not.toHaveBeenCalled();
        expect(store().pending).toEqual([]);
    });

    it('sends nothing when it was forgotten instead (declined, refused or failed)', () => {
        store().remember(signIn, authRequestPayload(signIn), 1_000, true);
        store().forget('ref-1');
        store().signedIn('ref-1');
        expect(mockRequestAnswered).not.toHaveBeenCalled();
    });
});
