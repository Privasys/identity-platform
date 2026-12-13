// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * A credential store that lost its key: every holder key on the phone goes,
 * and this device's registered keys are deregistered at privasys.id before
 * any new registration. Owed across launches until privasys.id says done.
 */

jest.mock('@/utils/storage', () => {
    const mockStore: Record<string, string> = {};
    return {
        mockStore,
        getItemAsync: jest.fn(async (k: string) => mockStore[k] ?? null),
        setItemAsync: jest.fn(async (k: string, v: string) => {
            mockStore[k] = v;
        }),
        deleteItemAsync: jest.fn(async (k: string) => {
            delete mockStore[k];
        }),
    };
});
jest.mock('@/stores/auth', () => ({ useAuthStore: { getState: () => ({ privasysId: { sessionToken: 'kept-session' } }) } }));
jest.mock('../../modules/native-keys/src/index', () => ({ deleteAllHolderKeys: jest.fn(async () => 2) }));
jest.mock('../services/credential-store', () => ({ openStore: jest.fn() }));

import { readFileSync } from 'fs';
import { join } from 'path';

import * as NativeKeys from '../../modules/native-keys/src/index';
import { deregisterPending, deregistrationPending, onStoreReset, openStoreChecked } from '../services/credential-reset';
import { openStore } from '../services/credential-store';

const mockStore = jest.requireMock('@/utils/storage').mockStore as Record<string, string>;
const fetchMock = jest.fn();

beforeEach(() => {
    for (const k of Object.keys(mockStore)) delete mockStore[k];
    jest.clearAllMocks();
    fetchMock.mockReset();
    (global as any).fetch = fetchMock;
    jest.spyOn(console, 'warn').mockImplementation(() => undefined);
});

describe('a reset store', () => {
    it('deletes every holder key here and deregisters this device\'s keys at privasys.id', async () => {
        fetchMock.mockResolvedValue({ status: 200 });
        (openStore as jest.Mock).mockResolvedValue('reset');
        await expect(openStoreChecked()).resolves.toBe('reset');
        expect(NativeKeys.deleteAllHolderKeys).toHaveBeenCalled();
        expect(fetchMock).toHaveBeenCalledWith('https://privasys.id/wallet/holder-keys/device', {
            method: 'DELETE',
            headers: { Authorization: 'Bearer wallet:kept-session' },
        });
        expect(await deregistrationPending()).toBe(false);
    });

    it('owes the deregistration while privasys.id cannot be told, across launches', async () => {
        for (const answer of [() => Promise.reject(new TypeError('Network request failed')), () => Promise.resolve({ status: 500 }), () => Promise.resolve({ status: 401 }), () => Promise.resolve({ status: 409 })]) {
            fetchMock.mockImplementationOnce(answer);
            await onStoreReset();
            expect(await deregistrationPending()).toBe(true);
        }
        fetchMock.mockResolvedValue({ status: 200 });
        await expect(deregisterPending('sign-in-session')).resolves.toBe(true);
        expect(fetchMock).toHaveBeenLastCalledWith('https://privasys.id/wallet/holder-keys/device', expect.objectContaining({
            headers: { Authorization: 'Bearer wallet:sign-in-session' },
        }));
        expect(await deregistrationPending()).toBe(false);
    });

    it('owes nothing when none is pending, and asks privasys.id nothing', async () => {
        await expect(deregisterPending('t')).resolves.toBe(true);
        expect(fetchMock).not.toHaveBeenCalled();
        (openStore as jest.Mock).mockResolvedValue('ready');
        await openStoreChecked();
        expect(NativeKeys.deleteAllHolderKeys).not.toHaveBeenCalled();
    });
});

describe('deleting every holder key, natively', () => {
    const read = (p: string) => readFileSync(join(__dirname, p), 'utf8');

    it('matches only the holder keys\' fixed prefix, never an id from JavaScript', () => {
        const swift = read('../../modules/native-keys/ios/NativeKeysModule.swift');
        const del = swift.slice(swift.indexOf('AsyncFunction("deleteAllHolderKeys")'), swift.indexOf('AsyncFunction("endHolderKeyWindow")'));
        expect(del).toMatch(/let prefix = Self\.keyTagPrefix \+ Self\.holderKeyPrefix/);
        expect(del).toMatch(/name\.hasPrefix\(prefix\)/);
        const kt = read('../../modules/native-keys/android/src/main/java/org/privasys/nativekeys/NativeKeysModule.kt');
        expect(kt).toMatch(/AsyncFunction\("deleteAllHolderKeys"\) \{\s*val prefix = aliasFor\(HOLDER_KEY_PREFIX, KIND_ATTESTED\)/);
        expect(kt).toMatch(/private const val HOLDER_KEY_PREFIX = "privasys\.cred-holder\."/);
    });
});

describe('wiping the wallet', () => {
    it('tries a deregistration first, then deletes every holder key, whatever privasys.id answers', async () => {
        const { clearCredentialResetLocalState } = jest.requireActual('../services/credential-reset') as typeof import('../services/credential-reset');
        for (const answer of [() => Promise.resolve({ status: 200 }), () => Promise.resolve({ status: 500 }), () => Promise.reject(new TypeError('Network request failed'))]) {
            fetchMock.mockReset();
            (NativeKeys.deleteAllHolderKeys as jest.Mock).mockClear();
            fetchMock.mockImplementationOnce(answer);
            await expect(clearCredentialResetLocalState()).resolves.toBeUndefined();
            expect(fetchMock).toHaveBeenCalledWith('https://privasys.id/wallet/holder-keys/device', expect.objectContaining({ method: 'DELETE', signal: expect.anything() }));
            expect(NativeKeys.deleteAllHolderKeys).toHaveBeenCalled();
        }
    });

    it('waits for privasys.id no longer than the timeout', async () => {
        jest.useFakeTimers();
        try {
            const { clearCredentialResetLocalState, WIPE_DEREGISTER_TIMEOUT_MS } = jest.requireActual('../services/credential-reset') as typeof import('../services/credential-reset');
            fetchMock.mockImplementationOnce((_url: string, init: { signal: AbortSignal }) => new Promise((_resolve, reject) => {
                init.signal.addEventListener('abort', () => reject(new Error('aborted')));
            }));
            const done = clearCredentialResetLocalState();
            await jest.advanceTimersByTimeAsync(WIPE_DEREGISTER_TIMEOUT_MS);
            await expect(done).resolves.toBeUndefined();
            expect(NativeKeys.deleteAllHolderKeys).toHaveBeenCalled();
        } finally {
            jest.useRealTimers();
        }
    });
});
