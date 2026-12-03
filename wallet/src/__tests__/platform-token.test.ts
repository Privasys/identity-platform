// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Each service is called with the key that names the holder as that service
 * knows them: Drive's own key at Drive (minted for Drive's client and that
 * Drive alone), the platform key everywhere else. Every key is kept, so a
 * second use never asks for Face ID, and nothing the wallet does by itself
 * mints one.
 */

const mockStore: Record<string, string> = {};
jest.mock('@/utils/storage', () => {
    // What expo-secure-store does: a name outside these characters throws.
    const named = (k: string) => {
        if (!/^[\w.-]+$/.test(k)) throw new Error('Invalid key provided to SecureStore');
        return k;
    };
    return {
        getItemAsync: jest.fn(async (k: string) => mockStore[named(k)] ?? null),
        setItemAsync: jest.fn(async (k: string, v: string) => {
            mockStore[named(k)] = v;
        }),
        deleteItemAsync: jest.fn(async (k: string) => {
            delete mockStore[named(k)];
        }),
    };
});
const mockAuthenticate = jest.fn(async () => ({ sessionToken: 'sess' }));
jest.mock('@/services/fido2', () => ({ authenticate: () => mockAuthenticate() }));
jest.mock('@/services/privasys-id', () => ({ ensurePrivasysSession: jest.fn(async () => ({ sessionToken: 'sess' })) }));

import { forgetPlatforms } from '@/services/platforms';
import {
    cachedDriveToken,
    callWithDriveKey,
    callWithHostKey,
    clearPlatformToken,
    rememberAttestedDrive,
    rememberDriveHost,
} from '@/services/platform-token';
import { useAuthStore } from '@/stores/auth';

/** The key a call to this host, or this Drive, is made with. */
const ok = async () => ({ status: 200 });
const tokenForHost = async (host: string) => (await callWithHostKey(host, ok, { interactive: true }))!.token;
const cachedTokenForHost = async (host: string) => (await callWithHostKey(host, ok, { interactive: false }))?.token ?? null;
const getDriveToken = async (appId: string) => (await callWithDriveKey(appId, ok, { interactive: true }))!.token;

const DRIVE = '11111111-2222-4333-8444-555555555555';
const DRIVE_AUD = 'app:11111111222243338444555555555555';
const OTHER_DRIVE = '99999999-2222-4333-8444-555555555555';

const bodies: { audience: string; client_id?: string }[] = [];
beforeAll(() => {
    useAuthStore.setState({
        credentials: [
            {
                credentialId: 'c1', rpId: 'privasys.id', origin: 'privasys.id', keyAlias: 'k',
                userHandle: 'h', userName: 'n', registeredAt: 1,
            },
        ],
    } as any);
    (global as any).fetch = jest.fn(async (url: string, init: any) => {
        if (url.endsWith('/wallet/platforms')) {
            return {
                ok: true,
                json: async () => ({
                    platforms: [{ audience: 'privasys-platform' }, { audience: 'privasys-platform-test', domains: ['test.example'] }],
                }),
            };
        }
        const body = JSON.parse(init.body);
        bodies.push(body);
        return {
            ok: true,
            json: async () => ({ token: `key ${body.audience}`, expires_at: Math.floor(Date.now() / 1000) + 30 * 86400 }),
        };
    });
});

beforeEach(async () => {
    for (const k of Object.keys(mockStore)) delete mockStore[k];
    forgetPlatforms();
    bodies.length = 0;
    mockAuthenticate.mockClear();
});

it('gives Drive a key for that Drive alone and everyone else the platform key', async () => {
    await rememberAttestedDrive('drive.example', DRIVE);
    expect(await tokenForHost('drive.example')).toBe(`key ${DRIVE_AUD}`);
    expect(await tokenForHost('mail.example')).toBe('key privasys-platform');
    expect(bodies).toEqual([
        { label: 'Privasys Wallet', audience: DRIVE_AUD, client_id: 'privasys-drive' },
        { label: 'Privasys Wallet', audience: 'privasys-platform' },
    ]);
    // Another Drive never gets this one's key.
    expect(await getDriveToken(OTHER_DRIVE)).toBe('key app:99999999222243338444555555555555');
});

it("never gives Drive's key to a host the wallet did not attest as Drive", async () => {
    await rememberAttestedDrive('drive.example', DRIVE);
    await tokenForHost('drive.example');
    // The control plane now says Drive is at another app's host.
    await rememberDriveHost('other-app.example');
    expect(await cachedTokenForHost('other-app.example')).toBeNull();
    expect(await tokenForHost('other-app.example')).toBe('key privasys-platform');
    expect(await cachedTokenForHost('other-app.example')).toBe('key privasys-platform');
    // Attested there as another app, it gets a key for that app alone.
    await rememberAttestedDrive('other-app.example', OTHER_DRIVE);
    expect(await cachedTokenForHost('other-app.example')).toBeNull();
    expect(await tokenForHost('other-app.example')).toBe('key app:99999999222243338444555555555555');
    expect(await tokenForHost('drive.example')).toBe('key privasys-platform');
});

it('keeps the key of every platform, so only the first use asks for Face ID', async () => {
    await rememberAttestedDrive('drive.example', DRIVE);
    for (const host of ['a.test.example', 'b.test.example', 'drive.example', 'mail.example']) await tokenForHost(host);
    expect(mockAuthenticate).toHaveBeenCalledTimes(3);
    for (const host of ['a.test.example', 'b.test.example', 'drive.example', 'mail.example']) await tokenForHost(host);
    expect(mockAuthenticate).toHaveBeenCalledTimes(3);
});

it('reads a kept key without ever asking for Face ID', async () => {
    await rememberAttestedDrive('drive.example', DRIVE);
    expect(await cachedTokenForHost('a.test.example')).toBeNull();
    expect(await cachedDriveToken(DRIVE)).toBeNull();
    expect(mockAuthenticate).not.toHaveBeenCalled();
    await tokenForHost('a.test.example');
    await tokenForHost('drive.example');
    expect(await cachedTokenForHost('b.test.example')).toBe('key privasys-platform-test');
    expect(await cachedDriveToken(DRIVE)).toBe(`key ${DRIVE_AUD}`);
});

it("drops the account key Drive used to get, and never uses it", async () => {
    await rememberAttestedDrive('drive.example', DRIVE);
    const old = 'privasys.platform-token.privasys-drive';
    mockStore[old] = JSON.stringify({ token: 'account', expiresAt: Date.now() + 1e11, audience: 'privasys-platform', mintedBy: 'c1' });
    expect(await getDriveToken(DRIVE)).toBe(`key ${DRIVE_AUD}`);
    expect(mockStore[old]).toBeUndefined();
});

it('the wipe finds every key, two kept at once and other Drives included', async () => {
    await rememberAttestedDrive('drive.example', DRIVE);
    await Promise.all([getDriveToken(DRIVE), getDriveToken(OTHER_DRIVE), tokenForHost('a.test.example'), tokenForHost('mail.example')]);
    expect(Object.keys(mockStore).filter((k) => k.startsWith('privasys.platform-token'))).toHaveLength(5);
    await clearPlatformToken();
    expect(Object.keys(mockStore).filter((k) => /platform-token|drive/.test(k))).toEqual([]);
});
