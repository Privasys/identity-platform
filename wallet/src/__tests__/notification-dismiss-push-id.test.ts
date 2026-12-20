// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * privasys.id's sign-in push goes to each phone with its own push id, and a
 * dismiss sends each other phone back its own ids: matched in the clear, so a
 * locked phone, whose keys stay shut, clears it too.
 */

jest.mock('react-native', () => ({ Platform: { OS: 'ios' } }));
jest.mock('@/services/push-token', () => ({ ensurePushToken: jest.fn(async () => null) }));
const mockPresented: { request: { identifier: string; content: { data: Record<string, unknown> } } }[] = [];
const mockDismissed: string[] = [];
jest.mock('expo-notifications', () => ({
    getPresentedNotificationsAsync: jest.fn(async () => mockPresented),
    dismissNotificationAsync: jest.fn(async (id: string) => {
        mockDismissed.push(id);
    }),
}));
const mockOpenSignInPush = jest.fn();
jest.mock('@/services/notified-sign-in', () => ({ openSignInPush: (...a: unknown[]) => mockOpenSignInPush(...a) }));

import { dismissFromPush, dismissPushIds, notificationKey } from '@/services/notification-dismiss';

const ID1 = 'AAAAAAAAAAAAAAAAAAAAAA';
const ID2 = 'BBBBBBBBBBBBBBBBBBBBBB';
const OTHER = 'CCCCCCCCCCCCCCCCCCCCCC';

const shown = (identifier: string, data: Record<string, unknown>) => ({ request: { identifier, content: { data } } });

beforeEach(() => {
    mockPresented.length = 0;
    mockDismissed.length = 0;
    mockOpenSignInPush.mockReset();
});

describe('dismissPushIds', () => {
    it('reads one id, or two dot-separated', () => {
        expect(dismissPushIds(ID1)).toEqual([ID1]);
        expect(dismissPushIds(`${ID1}.${ID2}`)).toEqual([ID1, ID2]);
    });

    it.each([
        ['not a string', 42],
        ['empty', ''],
        ['too short', 'short'],
        ['with a character outside base64url', `${ID1.slice(1)}+`],
        ['more than a sign-in rings', `${ID1}.${ID2}.${OTHER}`],
        ['an empty part', `${ID1}.`],
    ])('names nothing when %s', (_, v) => {
        expect(dismissPushIds(v)).toEqual([]);
    });
});

describe('a dismiss naming push ids', () => {
    it('clears the sign-in notifications given those ids, without opening anything', async () => {
        mockPresented.push(
            shown('n1', { type: 'sign-in', push_id: ID1, sealed_v2: 'x' }),
            shown('n2', { type: 'sign-in', push_id: ID2, sealed_v2: 'x' }),
            shown('n3', { type: 'sign-in', push_id: OTHER, sealed_v2: 'x' }),
            // Not a sign-in, even with a field of that name.
            shown('n4', { type: 'approval', push_id: ID1, message_id: 'm' }),
        );
        await expect(dismissFromPush({ type: 'notification-dismiss', push_id: `${ID1}.${ID2}` })).resolves.toBe(2);
        expect(mockDismissed).toEqual(['n1', 'n2']);
        expect(mockOpenSignInPush).not.toHaveBeenCalled();
    });

    it('clears nothing when the ids are badly formed, and does not fall back to a key', async () => {
        mockPresented.push(shown('n1', { type: 'sign-in', push_id: ID1 }));
        await expect(dismissFromPush({ type: 'notification-dismiss', push_id: 'nope', key: 'k' })).resolves.toBe(0);
        expect(mockDismissed).toEqual([]);
    });
});

describe('a dismiss naming a key', () => {
    it('clears by the key, as before', async () => {
        mockPresented.push(shown('n1', { type: 'approval', message_id: 'm-1' }), shown('n2', { type: 'approval', message_id: 'm-2' }));
        const key = notificationKey({ type: 'approval', message_id: 'm-1' })!;
        await expect(dismissFromPush({ type: 'notification-dismiss', key })).resolves.toBe(1);
        expect(mockDismissed).toEqual(['n1']);
    });

    it('does nothing for a push of another type', async () => {
        mockPresented.push(shown('n1', { type: 'sign-in', push_id: ID1 }));
        await expect(dismissFromPush({ type: 'sign-in', push_id: ID1 })).resolves.toBe(0);
        expect(mockDismissed).toEqual([]);
    });
});
