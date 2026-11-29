// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * The NativeKeys wrapper. Both platforms reject a failed key operation, so the
 * wrapper parses what resolves and lets a rejection through as it came.
 */

// Factories are declared inline: jest.mock is hoisted above every const in the
// file, and the wrapper asks for the native module as it loads.
jest.mock('react-native', () => ({ Platform: { OS: 'ios' } }));
jest.mock('expo-modules-core', () => {
    const native = { generateKey: jest.fn(), sign: jest.fn(), getPublicKey: jest.fn() };
    return { requireNativeModule: () => native, mockNative: native };
});

import { generateKey, getPublicKey, sign } from '../../modules/native-keys/src/index';

const mockNative = jest.requireMock('expo-modules-core').mockNative as Record<
    'generateKey' | 'sign' | 'getPublicKey',
    jest.Mock
>;

beforeEach(() => jest.resetAllMocks());

describe('NativeKeys wrapper', () => {
    it('parses the key info a key operation resolves with', async () => {
        const info = { keyId: 'k', publicKey: 'BAAA', hardwareBacked: true, protection: 'biometric' };
        mockNative.generateKey.mockResolvedValueOnce(JSON.stringify(info));
        mockNative.getPublicKey.mockResolvedValueOnce(JSON.stringify(info));

        await expect(generateKey('k', true)).resolves.toEqual(info);
        await expect(getPublicKey('k')).resolves.toEqual(info);
        expect(mockNative.generateKey).toHaveBeenCalledWith('k', true);
    });

    it('parses the signature', async () => {
        mockNative.sign.mockResolvedValueOnce('{"signature":"MEUCIQ"}');
        await expect(sign('k', 'ZGF0YQ')).resolves.toEqual({ signature: 'MEUCIQ' });
    });

    it.each([
        ['sign', () => sign('k', 'ZGF0YQ'), mockNative.sign],
        ['getPublicKey', () => getPublicKey('k'), mockNative.getPublicKey],
        ['generateKey', () => generateKey('k'), mockNative.generateKey],
    ])('passes a native rejection from %s through unchanged', async (_name, call, fn) => {
        const refusal = new Error("The operation couldn't be completed. (CryptoTokenKit error -3.)");
        fn.mockRejectedValueOnce(refusal);
        await expect(call()).rejects.toBe(refusal);
    });
});
