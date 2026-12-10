// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Registering this phone's push token says whether it wants the number on its
 * icon, read from the holder's settings, and only once they have been read.
 */

const mockSettings = { hydrated: false, iconBadge: true };

jest.mock('react-native', () => ({ Platform: { OS: 'ios' } }));
jest.mock('../services/devices', () => ({ myDeviceTag: jest.fn(async () => 'tag'), mainAccountUserId: (id: string) => id }));
jest.mock('../services/notify-seal', () => ({ mainAccountSealPub: jest.fn(() => '') }));
jest.mock('../services/privasys-id', () => ({ getPrivasysAccount: jest.fn() }));
jest.mock('../services/push-bind', () => ({
    registrationProof: jest.fn(async () => ({ bind_pub: 'pub', issued_at: 1, bind_sig: 'sig' })),
    repeatWhenBound: jest.fn(),
}));
jest.mock('../services/push-key', () => ({
    pushPublicKeyFor: jest.fn(async () => 'XWING'),
    replacePushKey: jest.fn(),
}));
jest.mock('../stores/settings', () => ({ useSettingsStore: { getState: () => mockSettings } }));

import { registerPushTokenWithIdp } from '../services/push-registration';

let sent: Record<string, unknown>[] = [];
// The answer privasys.id gives a registration carrying a push key.
let keyAnswer = 200;

beforeEach(() => {
    sent = [];
    keyAnswer = 200;
    (global as any).fetch = jest.fn(async (_url: string, init: { body: string }) => {
        const body = JSON.parse(init.body);
        sent.push(body);
        const status = body.xwing_pub ? keyAnswer : 200;
        return { ok: status === 200, status, json: async () => ({ bound: true }) };
    });
});

it('says nothing about the icon before the settings are read', async () => {
    Object.assign(mockSettings, { hydrated: false, iconBadge: false });
    await registerPushTokenWithIdp('session', 'ExponentPushToken[me]', 'enc', 'user');
    expect(sent[0]).not.toHaveProperty('badge');
});

it('sends the holder\'s choice once they are read', async () => {
    Object.assign(mockSettings, { hydrated: true, iconBadge: false });
    await registerPushTokenWithIdp('session', 'ExponentPushToken[me]', 'enc', 'user');
    expect(sent[0]).toMatchObject({ push_token: 'ExponentPushToken[me]', badge: false });

    Object.assign(mockSettings, { hydrated: true, iconBadge: true });
    await registerPushTokenWithIdp('session', 'ExponentPushToken[me]', 'enc', 'user');
    expect(sent[1]).toMatchObject({ badge: true });
});

describe('the push key', () => {
    it("goes with the phone's tag", async () => {
        await registerPushTokenWithIdp('session', 'ExponentPushToken[me]', 'enc', 'user');
        expect(sent).toHaveLength(1);
        expect(sent[0]).toMatchObject({ device_tag: 'tag', xwing_pub: 'XWING' });
    });

    it('falls back to registering without it when privasys.id refuses it', async () => {
        keyAnswer = 403;
        await registerPushTokenWithIdp('session', 'ExponentPushToken[me]', 'enc', 'user');
        expect(sent).toHaveLength(2);
        expect(sent[1]).not.toHaveProperty('xwing_pub');
        expect(sent[1]).toMatchObject({ push_token: 'ExponentPushToken[me]', device_tag: 'tag' });
    });

    it('does not fall back for a replacement: the old key must stay', async () => {
        keyAnswer = 403;
        await expect(
            registerPushTokenWithIdp('session', 'ExponentPushToken[me]', 'enc', 'user', false, 'NEW'),
        ).rejects.toThrow(/refused the new push key/);
        expect(sent).toHaveLength(1);
        expect(sent[0]).toMatchObject({ xwing_pub: 'NEW' });
    });
});
