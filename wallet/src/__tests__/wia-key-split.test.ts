// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * The WIA key split: the WIA names a key of its own (services/wia-key), never
 * the DID key. On Android that key is an attested Keystore key whose chain
 * goes to privasys.id; a kept key privasys.id refuses with
 * "android-challenge" is made anew once, and never otherwise.
 */

jest.mock('react-native', () => {
    const Platform = { OS: 'android' };
    return { Platform, mockPlatform: Platform };
});
jest.mock('expo-constants', () => ({ __esModule: true, default: { expoConfig: { version: '9.9.9' } } }));
jest.mock('@/stores/auth', () => ({
    useAuthStore: { getState: () => ({ privasysId: { userId: 'user-1', sessionToken: 'tok', sessionExpiresAt: Date.now() + 3_600_000 } }) },
}));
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
jest.mock('../services/privasys-id', () => ({ ensurePrivasysSession: jest.fn() }));
jest.mock('../services/biometrics', () => ({ holderKeyProtection: jest.fn(async () => 'biometric') }));
jest.mock('../services/did', () => ({ signWithDeviceKey: jest.fn(async () => 'c2Utc2ln') }));
jest.mock('../../modules/app-attest/src/index', () => ({
    getState: jest.fn(async () => ({ supported: true })),
    reset: jest.fn(async () => undefined),
    generateKey: jest.fn(async () => 'aa-key'),
    attestKey: jest.fn(async () => 'aa-object'),
    integrityToken: jest.fn(async () => 'never'),
}));
jest.mock('../../modules/native-keys/src/index', () => ({
    keyExists: jest.fn(),
    generateAttestedKey: jest.fn(),
    attestationChain: jest.fn(),
    signAttested: jest.fn(async () => ({ signature: 'YXQtc2ln' })),
    getPublicKey: jest.fn(async () => ({ keyId: 'k', publicKey: 'BHB1Yg', hardwareBacked: true })),
    generateKey: jest.fn(async () => ({ keyId: 'k', publicKey: 'BHB1Yg', hardwareBacked: true })),
}));

import * as AppAttest from '../../modules/app-attest/src/index';
import * as NativeKeys from '../../modules/native-keys/src/index';
import { signWithDeviceKey } from '../services/did';
import { ensureWia, getValidWia, signForVerifier, verifierDeviceKeyId } from '@/services/wia';
import { wiaKeyId } from '@/services/wia-key';

const mockStore = jest.requireMock('@/utils/storage').mockStore as Record<string, string>;
const mockPlatform = jest.requireMock('react-native').mockPlatform as { OS: string };
const nk = NativeKeys as unknown as Record<string, jest.Mock>;

const KEY = wiaKeyId('user-1');
const CHAIN = ['bGVhZg==', 'cm9vdA=='];
/** The n-th challenge privasys.id hands out, base64url. */
const C = (n: number) => Buffer.from(`challenge${n}`).toString('base64url');
const fetchMock = jest.fn();

type Answer = { status: number; body: unknown };
let enrolAnswers: Answer[] = [];
let challenges = 0;
const enrolBodies: Array<Record<string, unknown>> = [];

beforeEach(() => {
    for (const k of Object.keys(mockStore)) delete mockStore[k];
    for (const m of Object.values(nk)) if (typeof m?.mockClear === "function") m.mockClear();
    (signWithDeviceKey as jest.Mock).mockClear();
    (AppAttest.attestKey as jest.Mock).mockClear();
    (AppAttest.integrityToken as jest.Mock).mockClear();
    mockPlatform.OS = 'android';
    let exists = false;
    nk.keyExists.mockImplementation(async () => exists);
    nk.generateAttestedKey.mockImplementation(async () => {
        exists = true;
        return { keyId: KEY, publicKey: 'BHB1Yg', hardwareBacked: true, chain: CHAIN };
    });
    nk.generateKey.mockImplementation(async () => {
        exists = true;
        return { keyId: KEY, publicKey: 'BHB1Yg', hardwareBacked: true };
    });
    nk.attestationChain.mockResolvedValue(CHAIN);
    enrolAnswers = [];
    challenges = 0;
    enrolBodies.length = 0;
    fetchMock.mockReset();
    fetchMock.mockImplementation(async (url: string, init: { body: string }) => {
        if (url.endsWith('/wia/challenge')) {
            challenges++;
            return { ok: true, status: 200, json: async () => ({ challenge: C(challenges), expires_in: 60 }) };
        }
        enrolBodies.push(JSON.parse(init.body));
        const a = enrolAnswers.shift() ?? { status: 200, body: { wia: 'wia-jwt', expires_at: Math.floor(Date.now() / 1000) + 48 * 3600, level: 'strict' } };
        return { ok: a.status === 200, status: a.status, json: async () => a.body, text: async () => JSON.stringify(a.body) };
    });
    (global as any).fetch = fetchMock;
});

const refused = (reason: string): Answer => ({ status: 403, body: { error: 'refused', reason } });

describe('the WIA key', () => {
    it('is its own key per identity, never the DID key', () => {
        expect(KEY).not.toBe('privasys-wallet-default');
        expect(KEY.startsWith('privasys-wia.')).toBe(true);
        expect(wiaKeyId('user-2')).not.toBe(KEY);
        expect(() => wiaKeyId('')).toThrow();
    });
});

describe('Android enrolment', () => {
    it('makes an attested key for the challenge and sends its chain, with no Play Integrity token', async () => {
        await expect(ensureWia()).resolves.toBe('wia-jwt');
        expect(nk.generateAttestedKey).toHaveBeenCalledWith(KEY, C(1), 30);
        expect(nk.signAttested).toHaveBeenCalledWith(KEY, C(1));
        expect(enrolBodies[0]).toMatchObject({
            platform: 'android',
            challenge: C(1),
            holder_pub: 'BHB1Yg',
            holder_sig: 'YXQtc2ln',
            attestation: { chain: CHAIN },
        });
        expect(AppAttest.integrityToken).not.toHaveBeenCalled();
        expect(signWithDeviceKey).not.toHaveBeenCalled();
        expect(JSON.parse(mockStore['privasys.wia']).keyId).toBe(KEY);
    });

    it('renews with the kept key and its chain, making no new key', async () => {
        await ensureWia();
        delete mockStore['privasys.wia'];
        nk.generateAttestedKey.mockClear();
        await expect(ensureWia()).resolves.toBe('wia-jwt');
        expect(nk.generateAttestedKey).not.toHaveBeenCalled();
        expect(nk.attestationChain).toHaveBeenCalledWith(KEY);
        expect(enrolBodies[1]).toMatchObject({ challenge: C(2), attestation: { chain: CHAIN } });
    });

    it('makes a new key once when privasys.id refuses the kept one with android-challenge', async () => {
        await ensureWia();
        delete mockStore['privasys.wia'];
        nk.generateAttestedKey.mockClear();
        enrolAnswers = [refused('android-challenge')];
        await expect(ensureWia()).resolves.toBe('wia-jwt');
        expect(nk.generateAttestedKey).toHaveBeenCalledTimes(1);
        expect(nk.generateAttestedKey).toHaveBeenCalledWith(KEY, C(3), 30);
    });

    it('never makes a second new key, nor loops', async () => {
        await ensureWia();
        delete mockStore['privasys.wia'];
        nk.generateAttestedKey.mockClear();
        enrolAnswers = [refused('android-challenge'), refused('android-challenge')];
        await expect(ensureWia()).resolves.toBeNull();
        expect(nk.generateAttestedKey).toHaveBeenCalledTimes(1);
        expect(enrolBodies).toHaveLength(3);
    });

    it('makes no new key for a refusal a new key would not cure', async () => {
        await ensureWia();
        for (const reason of ['android-revoked', 'android-device-unlocked', 'android-revocation-unknown', 'android-no-evidence']) {
            delete mockStore['privasys.wia'];
            nk.generateAttestedKey.mockClear();
            enrolAnswers = [refused(reason)];
            await expect(ensureWia()).resolves.toBeNull();
            expect(nk.generateAttestedKey).not.toHaveBeenCalled();
        }
        delete mockStore['privasys.wia'];
        enrolAnswers = [{ status: 401, body: { error: 'session' } }];
        await expect(ensureWia()).resolves.toBeNull();
        expect(nk.generateAttestedKey).not.toHaveBeenCalled();
    });

    it('makes no second key when a key made for this very challenge is refused', async () => {
        enrolAnswers = [refused('android-challenge')];
        await expect(ensureWia()).resolves.toBeNull();
        expect(nk.generateAttestedKey).toHaveBeenCalledTimes(1);
        expect(enrolBodies).toHaveLength(1);
    });
});

describe('iOS enrolment', () => {
    it('uses a Secure Enclave key of its own, proven by App Attest', async () => {
        mockPlatform.OS = 'ios';
        await expect(ensureWia()).resolves.toBe('wia-jwt');
        expect(nk.generateKey).toHaveBeenCalledWith(KEY, true);
        expect(signWithDeviceKey).toHaveBeenCalledWith(C(1), KEY);
        expect(nk.generateAttestedKey).not.toHaveBeenCalled();
        expect(enrolBodies[0]).toMatchObject({ platform: 'ios', attestation: { key_id: 'aa-key', attestation: 'aa-object' } });
    });
});

describe('the cached WIA', () => {
    it('is not used when it names no key or another key (one from before the split)', async () => {
        nk.keyExists.mockResolvedValue(true);
        const later = Date.now() + 48 * 3600 * 1000;
        mockStore['privasys.wia'] = JSON.stringify({ jwt: 'old', expiresAt: later });
        await expect(getValidWia()).resolves.toBeNull();
        mockStore['privasys.wia'] = JSON.stringify({ jwt: 'old', expiresAt: later, keyId: 'privasys-wallet-default' });
        await expect(getValidWia()).resolves.toBeNull();
        mockStore['privasys.wia'] = JSON.stringify({ jwt: 'mine', expiresAt: later, keyId: KEY });
        await expect(getValidWia()).resolves.toBe('mine');
    });

    it('is not used when its key is gone from the phone', async () => {
        nk.keyExists.mockResolvedValue(false);
        mockStore['privasys.wia'] = JSON.stringify({ jwt: 'mine', expiresAt: Date.now() + 48 * 3600 * 1000, keyId: KEY });
        await expect(getValidWia()).resolves.toBeNull();
    });
});

describe('the verifier-facing device key', () => {
    it('is the WIA key, made by enrolling when missing, and signs for verifiers', async () => {
        await expect(verifierDeviceKeyId()).resolves.toBe(KEY);
        expect(nk.generateAttestedKey).toHaveBeenCalledTimes(1);
        await expect(signForVerifier('ZGF0YQ')).resolves.toBe('YXQtc2ln');
        expect(nk.signAttested).toHaveBeenLastCalledWith(KEY, 'ZGF0YQ');
        expect(signWithDeviceKey).not.toHaveBeenCalled();
    });

    it('refuses when no key could be made, rather than falling back to the DID key', async () => {
        nk.generateAttestedKey.mockRejectedValueOnce(new Error('no secure hardware'));
        await expect(verifierDeviceKeyId()).rejects.toThrow('no device key for verifiers');
        expect(signWithDeviceKey).not.toHaveBeenCalled();
    });
});
