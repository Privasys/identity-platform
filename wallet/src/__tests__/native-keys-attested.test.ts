// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * The NativeKeys wrapper for attested keys (Android Keystore attestation): it
 * passes the challenge and the auth window through, refuses an answer without
 * a chain, and makes nothing on another platform.
 */

jest.mock('react-native', () => {
    const Platform = { OS: 'android' };
    return { Platform, mockPlatform: Platform };
});
jest.mock('expo-modules-core', () => {
    const native = {
        generateAttestedKey: jest.fn(),
        attestationChain: jest.fn(),
        signAttested: jest.fn(),
        keyExists: jest.fn(),
    };
    return { requireNativeModule: () => native, mockNative: native };
});

import {
    attestationChain,
    generateAttestedKey,
    keyExists,
    signAttested,
} from '../../modules/native-keys/src/index';

const mockNative = jest.requireMock('expo-modules-core').mockNative as Record<
    'generateAttestedKey' | 'attestationChain' | 'signAttested' | 'keyExists',
    jest.Mock
>;
const mockPlatform = jest.requireMock('react-native').mockPlatform as { OS: string };

const CHAIN = ['bGVhZg==', 'aW50ZXJtZWRpYXRl', 'cm9vdA=='];

beforeEach(() => {
    for (const m of Object.values(mockNative)) m.mockReset();
    mockPlatform.OS = 'android';
});

describe('attested keys', () => {
    it('makes a key with the challenge and auth window given, and returns its chain', async () => {
        mockNative.generateAttestedKey.mockResolvedValue(
            JSON.stringify({ keyId: 'wia', publicKey: 'BAAA', hardwareBacked: true, chain: CHAIN }),
        );
        await expect(generateAttestedKey('wia', 'Y2hhbGxlbmdl', 30)).resolves.toEqual({
            keyId: 'wia',
            publicKey: 'BAAA',
            hardwareBacked: true,
            chain: CHAIN,
        });
        expect(mockNative.generateAttestedKey).toHaveBeenCalledWith('wia', 'Y2hhbGxlbmdl', 30);
    });

    it('refuses a key that came back without a chain, or with only a leaf', async () => {
        for (const chain of [undefined, [], ['bGVhZg==']]) {
            mockNative.generateAttestedKey.mockResolvedValue(JSON.stringify({ keyId: 'wia', publicKey: 'BAAA', hardwareBacked: true, chain }));
            await expect(generateAttestedKey('wia', 'Y2hhbGxlbmdl', 30)).rejects.toThrow('without its chain');
        }
    });

    it('reads the chain of a key, and signs with it', async () => {
        mockNative.attestationChain.mockResolvedValue(JSON.stringify({ chain: CHAIN }));
        await expect(attestationChain('wia')).resolves.toEqual(CHAIN);
        mockNative.signAttested.mockResolvedValue(JSON.stringify({ signature: 'c2ln' }));
        await expect(signAttested('wia', 'ZGF0YQ')).resolves.toEqual({ signature: 'c2ln' });
        expect(mockNative.signAttested).toHaveBeenCalledWith('wia', 'ZGF0YQ');
    });

    it('asks for an attested key by its own kind', async () => {
        mockNative.keyExists.mockResolvedValue(true);
        await keyExists('wia', 'attested');
        expect(mockNative.keyExists).toHaveBeenCalledWith('wia', 'attested');
    });

    it('makes, reads and signs nothing on iOS', async () => {
        mockPlatform.OS = 'ios';
        await expect(generateAttestedKey('wia', 'Y2hhbGxlbmdl', 30)).rejects.toThrow('Android only');
        await expect(attestationChain('wia')).rejects.toThrow('Android only');
        await expect(signAttested('wia', 'ZGF0YQ')).rejects.toThrow('Android only');
        expect(mockNative.generateAttestedKey).not.toHaveBeenCalled();
        expect(mockNative.signAttested).not.toHaveBeenCalled();
    });
});
