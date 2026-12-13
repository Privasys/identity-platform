// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Holder keys for verifier credentials: their own id prefix, the attestation
 * challenge and auth window on Android, and the JWK thumbprint that binds a
 * credential to its key.
 */

jest.mock('react-native', () => {
    const Platform = { OS: 'android' };
    return { Platform, mockPlatform: Platform };
});
jest.mock('../../modules/native-keys/src/index', () => ({
    generateAttestedKey: jest.fn(),
    generateKey: jest.fn(),
    deleteKey: jest.fn(async () => undefined),
    sign: jest.fn(),
    signAttested: jest.fn(),
}));

import { createHash } from 'crypto';

import * as NativeKeys from '../../modules/native-keys/src/index';
import {
    deleteHolderKey,
    HOLDER_KEY_AUTH_SECONDS,
    isHolderKeyId,
    jwkOf,
    makeHolderKey,
    thumbprintOf,
} from '@/services/credential-keys';
import { bytesToBase64url } from '@/utils/encoding';

const mockPlatform = jest.requireMock('react-native').mockPlatform as { OS: string };
const nk = NativeKeys as unknown as Record<string, jest.Mock>;
const point = () => {
    const p = new Uint8Array(65);
    p[0] = 0x04;
    for (let i = 1; i < 65; i++) p[i] = i;
    return bytesToBase64url(p);
};

beforeEach(() => {
    jest.clearAllMocks();
    mockPlatform.OS = 'android';
    nk.generateAttestedKey.mockResolvedValue({ keyId: 'k', publicKey: point(), hardwareBacked: true, chain: ['bGVhZg==', 'cm9vdA=='] });
    nk.generateKey.mockResolvedValue({ keyId: 'k', publicKey: point(), hardwareBacked: true });
});

describe('a holder key', () => {
    it('has its own id prefix, which nothing else uses', async () => {
        const k = await makeHolderKey('cn');
        expect(isHolderKeyId(k.id)).toBe(true);
        expect(isHolderKeyId('privasys-wallet-default')).toBe(false);
        expect(isHolderKeyId('privasys-wia.0123')).toBe(false);
    });

    it('on Android, is attested for SHA-256 of the c_nonce, usable for 30 s after authentication', async () => {
        const k = await makeHolderKey('cn-1');
        const want = createHash('sha256').update('cn-1').digest('base64url');
        expect(nk.generateAttestedKey).toHaveBeenCalledWith(k.id, want, 30);
        expect(HOLDER_KEY_AUTH_SECONDS).toBe(30);
        expect(k.chain).toEqual(['bGVhZg==', 'cm9vdA==']);
    });

    it('on iOS, is a Secure Enclave key, attested later through privasys.id', async () => {
        mockPlatform.OS = 'ios';
        const k = await makeHolderKey('cn');
        expect(nk.generateKey).toHaveBeenCalledWith(k.id, true);
        expect(k.chain).toBeUndefined();
    });

    it('is named by its RFC 7638 thumbprint', async () => {
        const jwk = jwkOf(point());
        const canonical = `{"crv":"P-256","kty":"EC","x":"${jwk.x}","y":"${jwk.y}"}`;
        expect(thumbprintOf(jwk)).toBe(createHash('sha256').update(canonical).digest('base64url'));
        expect(() => jwkOf(bytesToBase64url(new Uint8Array(33)))).toThrow();
    });

    it('is the only kind of key deleteHolderKey deletes', async () => {
        await deleteHolderKey('privasys-wallet-default');
        await deleteHolderKey('privasys-wia.0123');
        expect(nk.deleteKey).not.toHaveBeenCalled();
        const k = await makeHolderKey('cn');
        await deleteHolderKey(k.id);
        expect(nk.deleteKey).toHaveBeenCalledWith(k.id, 'attested');
    });
});

describe('closing the holder keys\' window', () => {
    it('logs a failure to close, by count only, and does not throw', async () => {
        (NativeKeys as unknown as Record<string, jest.Mock>).endHolderKeyWindow = jest.fn(async () => {
            throw new Error('native');
        });
        const warn = jest.spyOn(console, 'warn').mockImplementation(() => undefined);
        const { endHolderKeyWindow } = jest.requireActual('@/services/credential-keys') as typeof import('@/services/credential-keys');
        await expect(endHolderKeyWindow()).resolves.toBeUndefined();
        expect(warn).toHaveBeenCalledWith(expect.stringMatching(/did not close \(1 this launch\)/));
        warn.mockRestore();
    });
});
