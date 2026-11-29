// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * The NativeKeys wrapper for approval and receive keys. The approval key signs
 * only texts that start with an approval domain line; the native side does the
 * per-signature authentication, and a dismissed prompt rejects with a code the
 * wrapper recognises.
 */

// Factories are declared inline: jest.mock is hoisted above every const in the
// file, and the wrapper asks for the native module as it loads.
jest.mock('react-native', () => ({ Platform: { OS: 'android' } }));
jest.mock('expo-modules-core', () => {
    const native = {
        generateApprovalKey: jest.fn(),
        signApproval: jest.fn(),
        generateReceiveKey: jest.fn(),
        deleteKey: jest.fn(),
        keyExists: jest.fn(),
        getPublicKey: jest.fn(),
    };
    return { requireNativeModule: () => native, mockNative: native };
});

import {
    APPROVAL_CANCELLED,
    deleteKey,
    generateApprovalKey,
    generateReceiveKey,
    getPublicKey,
    isApprovalCancelled,
    keyExists,
    signApproval,
} from '../../modules/native-keys/src/index';

const mockNative = jest.requireMock('expo-modules-core').mockNative as Record<
    'generateApprovalKey' | 'signApproval' | 'generateReceiveKey' | 'deleteKey' | 'keyExists' | 'getPublicKey',
    jest.Mock
>;

const b64url = (text: string) => Buffer.from(text, 'utf8').toString('base64url');

beforeEach(() => jest.resetAllMocks());

describe('approval and receive keys', () => {
    it('parses the key info of a new approval or receive key', async () => {
        const approval = { keyId: 'phone', publicKey: 'BA', hardwareBacked: true, protection: 'passcode' };
        const receive = { keyId: 'phone', publicKey: 'BB', hardwareBacked: true, protection: 'none' };
        mockNative.generateApprovalKey.mockResolvedValueOnce(JSON.stringify(approval));
        mockNative.generateReceiveKey.mockResolvedValueOnce(JSON.stringify(receive));

        await expect(generateApprovalKey('phone')).resolves.toEqual(approval);
        await expect(generateReceiveKey('phone')).resolves.toEqual(receive);
        expect(mockNative.generateApprovalKey).toHaveBeenCalledWith('phone');
        expect(mockNative.generateReceiveKey).toHaveBeenCalledWith('phone');
    });

    it.each([
        'privasys-vault-approval/v2',
        'privasys-vault-approval-batch/v2',
        'privasys-holder-statement/v1',
        'privasys-issuer-record/v1',
    ])('signs a text that starts with %s', async (domain) => {
        const text = b64url(`${domain}\nabc\n42`);
        mockNative.signApproval.mockResolvedValueOnce('{"signature":"MEUCIQ"}');

        await expect(signApproval('phone', text, 'Approve the key')).resolves.toEqual({ signature: 'MEUCIQ' });
        expect(mockNative.signApproval).toHaveBeenCalledWith('phone', text, 'Approve the key');
    });

    it.each([
        ['a WebAuthn challenge', b64url('{"type":"webauthn.get","challenge":"x"}')],
        ['an unknown domain', b64url('privasys-vault-approval/v1\nabc')],
        ['a domain with no following line', b64url('privasys-vault-approval/v2')],
        ['a domain that only starts like one', b64url('privasys-vault-approval/v2x\nabc')],
        ['a carriage return in the domain line', b64url('privasys-vault-approval/v2\r\nabc')],
        ['standard base64', Buffer.from('privasys-vault-approval/v2\n??>').toString('base64')],
        ['an empty text', ''],
    ])('refuses %s without asking the phone', async (_name, text) => {
        await expect(signApproval('phone', text, 'Approve')).rejects.toThrow(/refused/);
        expect(mockNative.signApproval).not.toHaveBeenCalled();
    });

    it('refuses an empty reason', async () => {
        await expect(signApproval('phone', b64url('privasys-vault-approval/v2\nx'), '  ')).rejects.toThrow(/reason/);
        expect(mockNative.signApproval).not.toHaveBeenCalled();
    });

    it('passes a cancel through with its code, and tells it from a failure', async () => {
        const cancel = Object.assign(new Error('cancelled: the authentication for this approval was dismissed'), {
            code: APPROVAL_CANCELLED,
        });
        mockNative.signApproval.mockRejectedValueOnce(cancel);

        const error = await signApproval('phone', b64url('privasys-holder-statement/v1\nx'), 'Add a phone').catch(
            (e: unknown) => e,
        );
        expect(error).toBe(cancel);
        expect(isApprovalCancelled(error)).toBe(true);
        expect(isApprovalCancelled(Object.assign(new Error('lockout'), { code: 'ERR_APPROVAL_AUTHENTICATION' }))).toBe(
            false,
        );
        expect(isApprovalCancelled(null)).toBe(false);
        expect(isApprovalCancelled('ERR_APPROVAL_CANCELLED')).toBe(false);
    });

    it('names the key kind for delete, exists and public key, and leaves signing keys as they were', async () => {
        mockNative.keyExists.mockResolvedValue(true);
        mockNative.getPublicKey.mockResolvedValue('{"keyId":"phone","publicKey":"BA","hardwareBacked":true}');

        await deleteKey('phone', 'approval');
        await deleteKey('phone', 'receive');
        await deleteKey('device');
        await keyExists('phone', 'receive');
        await keyExists('device');
        await getPublicKey('phone', 'approval');
        await getPublicKey('device');

        expect(mockNative.deleteKey.mock.calls).toEqual([['phone', 'approval'], ['phone', 'receive'], ['device']]);
        expect(mockNative.keyExists.mock.calls).toEqual([['phone', 'receive'], ['device']]);
        expect(mockNative.getPublicKey.mock.calls).toEqual([['phone', 'approval'], ['device']]);
    });
});
