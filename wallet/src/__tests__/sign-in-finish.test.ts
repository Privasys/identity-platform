// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * The one sign-in finish: the voucher, the attribute patch and the relay in
 * that order, nothing kept for a sign-in the browser never received, and the
 * parameters that tell the paths apart.
 */

jest.mock('@/utils/storage', () => ({
    getItemAsync: jest.fn(async () => null),
    setItemAsync: jest.fn(async () => undefined),
    deleteItemAsync: jest.fn(async () => undefined),
}));

jest.mock('expo-localization', () => ({
    getLocales: () => [{ languageTag: 'en-GB', languageCode: 'en', regionCode: 'GB' }],
}));

const calls: string[] = [];

jest.mock('@/services/sign-in-disclosure', () => ({
    resolveRequestedAttributes: jest.fn(async () => {
        calls.push('resolve');
        return { name: 'Alex Example' };
    }),
    patchSessionAttributesFirst: jest.fn(async () => {
        calls.push('patch');
    }),
}));

jest.mock('@/services/broker', () => ({
    relaySessionToken: jest.fn(async () => {
        calls.push('relay');
    }),
}));

jest.mock('@/services/notified-sign-in', () => ({
    mintReachHandle: jest.fn(async () => 'prh1.handle'),
}));
jest.mock('@/services/devices', () => ({
    deviceLabel: jest.fn(async () => 'Test phone'),
}));

jest.mock('@/services/push-registration', () => ({
    registerPushTokenWithIdp: jest.fn(async () => {
        calls.push('push');
    }),
}));

jest.mock('@/services/notify-seal', () => ({
    identitySealPub: jest.fn(() => 'seal-pub'),
}));

jest.mock('@/services/wia', () => ({
    ensureWia: jest.fn(async () => undefined),
}));

jest.mock('../../modules/native-keys/src/index', () => ({
    deleteKey: jest.fn(async () => undefined),
}));

import { relaySessionToken } from '@/services/broker';
import { mintReachHandle } from '@/services/notified-sign-in';
import { registerPushTokenWithIdp } from '@/services/push-registration';
import { setPushToken } from '@/services/push-token';
import { finishSignIn, sanitizeRelayExpiresAt, sessionForBrowser, type SignInFinish } from '@/services/sign-in-finish';
import type { QRPayload } from '@/services/sign-in-payload';
import { useAuthStore } from '@/stores/auth';
import { useSessionsStore } from '@/stores/sessions';
import { useTrustedAppsStore } from '@/stores/trusted-apps';
import * as NativeKeys from '../../modules/native-keys/src/index';

const payload: QRPayload = {
    origin: 'privasys.id',
    sessionId: 'session-1',
    rpId: 'privasys.id',
    brokerUrl: 'wss://broker.example.test',
    clientId: 'client-1',
    appName: 'Example',
    mode: 'session-relay',
    appHost: 'app.example.test',
    requestedAttributes: ['name'],
};

function input(extra: Partial<SignInFinish> = {}): SignInFinish {
    return {
        payload,
        ceremony: {
            sessionToken: 'wallet-session',
            host: 'privasys.id',
            rpId: 'privasys.id',
            userId: 'user-1',
            subject: 'pairwise-sub',
            sessionRelay: { sessionId: 'relay-session-1', encPub: 'enc', sdkPub: 'sdk', expiresAt: Date.now() + 600_000 },
        },
        channel: 'qr',
        attestation: null,
        approved: new Set(['name']),
        selfie: null,
        pushToken: 'push-token',
        voucher: async () => {
            calls.push('voucher');
        },
        extraApps: async () => [],
        grantSpend: () => {
            calls.push('spend');
        },
        trust: { kind: 'refresh', attested: null, verified: false, target: null },
        graceSec: 0,
        onRelaying: () => {
            calls.push('relaying');
        },
        ...extra,
    };
}

// The voucher wait arms a timer the race no longer needs; fake timers keep it
// from holding the run open.
beforeAll(() => {
    jest.useFakeTimers();
    jest.spyOn(console, 'log').mockImplementation(() => undefined);
});
afterAll(() => {
    jest.useRealTimers();
});

beforeEach(() => {
    calls.length = 0;
    jest.clearAllMocks();
    useAuthStore.setState({ credentials: [] });
    useSessionsStore.setState({ sessions: [] } as never);
    useTrustedAppsStore.setState({ apps: [] });
});

describe('finishing a sign-in', () => {
    it('sends the voucher, then the patch, then the relay, and keeps the rest afterwards', async () => {
        const out = await finishSignIn(input());
        expect(out).toEqual({ relayed: true, attributes: { name: 'Alex Example' } });
        expect(calls).toEqual(['relaying', 'resolve', 'voucher', 'patch', 'relay', 'push', 'spend']);
    });

    it('uses the push token that arrived while the sign-in was under way', async () => {
        setPushToken('late-token');
        await finishSignIn(input({ pushToken: null }));
        expect((relaySessionToken as jest.Mock).mock.calls[0][3]).toBe('late-token');
        expect(calls).toContain('push');
    });

    it('relays nothing without every essential attribute', async () => {
        const warn = jest.spyOn(console, 'warn').mockImplementation(() => undefined);
        const out = await finishSignIn(input({ payload: { ...payload, requestedAttributes: ['name', 'email'] } }));
        expect(out).toEqual({ relayed: false, undelivered: ['email'] });
        expect(relaySessionToken).not.toHaveBeenCalled();
        expect(calls).not.toContain('voucher');
        warn.mockRestore();
    });

    it('keeps no credential when the relay fails', async () => {
        (relaySessionToken as jest.Mock).mockRejectedValueOnce(new Error('broker gone'));
        await expect(
            finishSignIn(input({ trust: { kind: 'persist', credential: { credentialId: 'cred-new', keyAlias: 'alias-new' } } })),
        ).rejects.toThrow('broker gone');
        expect(useAuthStore.getState().credentials).toEqual([]);
        expect(calls).not.toContain('spend');
    });

    it('saves a registration and retires the credential it replaced', async () => {
        useAuthStore.setState({
            credentials: [
                { credentialId: 'cred-old', rpId: 'privasys.id', origin: 'privasys.id', keyAlias: 'alias-old', userHandle: '', userName: '', registeredAt: 1 },
            ],
        });
        await finishSignIn(
            input({
                trust: {
                    kind: 'persist',
                    credential: { credentialId: 'cred-new', keyAlias: 'alias-new' },
                    replace: { credentialId: 'cred-old', keyAlias: 'alias-old' },
                },
            }),
        );
        expect(useAuthStore.getState().credentials.map((c) => c.credentialId)).toEqual(['cred-new']);
        expect(NativeKeys.deleteKey).toHaveBeenCalledWith('alias-old');
        expect(useTrustedAppsStore.getState().apps.map((a) => a.rpId)).toEqual(['app.example.test']);
    });

    it('files the live session under the app, a registration as a sign-in, so one app has one card', async () => {
        await finishSignIn(input());
        await finishSignIn(
            input({
                trust: { kind: 'persist', credential: { credentialId: 'cred-new', keyAlias: 'alias-new' } },
                ceremony: { ...input().ceremony, sessionRelay: { sessionId: 'relay-session-2', encPub: 'enc', sdkPub: 'sdk', expiresAt: Date.now() + 600_000 } },
            }),
        );
        const keys = useSessionsStore.getState().sessions.map((s) => [s.sessionId, s.rpId]);
        expect(keys).toEqual(expect.arrayContaining([
            ['relay-session-1', 'app.example.test'],
            ['relay-session-2', 'app.example.test'],
        ]));
    });

    it('opens the biometric grace it is given', async () => {
        await finishSignIn(input({ graceSec: 30 }));
        expect(useAuthStore.getState().checkUnlocked()).toBe(true);
    });
});

describe('the session the page is given', () => {
    const relayed = () => JSON.stringify((relaySessionToken as jest.Mock).mock.calls);

    it('is "done" after a sign-in at privasys.id', async () => {
        await finishSignIn(input({ payload: { ...payload, origin: 'app.example.test', rpId: 'app.example.test' } }));
        expect((relaySessionToken as jest.Mock).mock.calls[0][2]).toBe('done');
        // privasys.id's own session asks for the reach handle, which goes beside the push token.
        expect(mintReachHandle).toHaveBeenCalledWith('wallet-session', expect.any(String));
        expect((relaySessionToken as jest.Mock).mock.calls[0][7]).toBe('prh1.handle');
        expect(relayed()).not.toContain('wallet-session');
        expect((registerPushTokenWithIdp as jest.Mock).mock.calls[0][0]).toBe('wallet-session');
    });

    it('is the one of a host with passkeys of its own', async () => {
        await finishSignIn(input({ ceremony: { sessionToken: 'app-session', host: 'app.example.test', rpId: 'app.example.test' } }));
        expect((relaySessionToken as jest.Mock).mock.calls[0][2]).toBe('app-session');
        // An app's own session never goes to privasys.id for a reach handle.
        expect(mintReachHandle).not.toHaveBeenCalled();
        expect((relaySessionToken as jest.Mock).mock.calls[0][7]).toBeNull();
    });

    it.each(['privasys.id', 'PRIVASYS.ID', 'Privasys.id.', 'privasys.id:443', 'https://privasys.id/x', 'a@privasys.id', 'www.privasys.id', ' privasys.id ', ''])(
        'is "done" at %p', (host) => {
            for (const rpId of [host, 'privasys.id', 'app.example.test']) {
                expect(sessionForBrowser({ sessionToken: 'wallet-session', host, rpId })).toBe('done');
            }
        });

    it.each([
        ['another relying party', 'app-session', 'app.example.test', 'other.example.test'],
        ['a name that only ends alike', 'app-session', 'myapp.example.test', 'app.example.test'],
        ['privasys.id as the relying party', 'app-session', 'app.example.test', 'privasys.id'],
        ['no relying party', 'app-session', 'app.example.test', ''],
        ['a privasys.id session', 'pws_abc', 'app.example.test', 'app.example.test'],
    ])('is "done" for %s', (_n, sessionToken, host, rpId) => {
        expect(sessionForBrowser({ sessionToken, host, rpId })).toBe('done');
    });

    it.each(['privasys.id.example.test', 'notprivasys.id', 'app.apps.privasys.org'])('is sent at %p', (host) => {
        expect(sessionForBrowser({ sessionToken: 'app-session', host, rpId: host })).toBe('app-session');
        expect(sessionForBrowser({ sessionToken: 'app-session', host: `x.${host}:8443`, rpId: host })).toBe('app-session');
    });
});

describe('the live session expiry', () => {
    const now = 1_800_000_000_000;

    it('keeps a future epoch-ms', () => {
        expect(sanitizeRelayExpiresAt(now + 60_000, now)).toBe(now + 60_000);
    });

    it('reads a seconds value as seconds', () => {
        expect(sanitizeRelayExpiresAt(now / 1000 + 60, now)).toBe(now + 60_000);
    });

    it('gives a missing or past value five minutes', () => {
        expect(sanitizeRelayExpiresAt(undefined, now)).toBe(now + 300_000);
        expect(sanitizeRelayExpiresAt(now - 1, now)).toBe(now + 300_000);
    });
});
