// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Every connection to an enclave requires the hybrid post-quantum key
 * exchange; only a host reached as an ordinary public-TLS site is left to
 * prefer it. Checked on what reaches the native module, below every caller.
 */

jest.mock('expo-modules-core', () => {
    const native = {
        verify: jest.fn(async () => JSON.stringify({ valid: true })),
        requestWith: jest.fn(async () => JSON.stringify({ status: 200, body: '{}' })),
        requestBytes: jest.fn(async () => ({ status: 200, body: new Uint8Array(0) })),
        request: jest.fn(),
        post: jest.fn(),
    };
    return { requireNativeModule: () => native };
});
jest.mock('react-native', () => ({ Platform: { OS: 'ios' } }));

import { makeRaTlsFetch, post, RaTlsError, request, requestBytes, verify } from '../../modules/native-ratls/src/index';

const mockNative = jest.requireMock('expo-modules-core').requireNativeModule() as Record<string, jest.Mock>;
const optionsOf = (call: unknown[]) => JSON.parse(call[7] as string);

beforeEach(() => jest.clearAllMocks());

describe('the key exchange of a connection', () => {
    it('is required to be post-quantum when verifying an enclave, whatever the policy says', async () => {
        await verify('app.example', 443, { tee: 'tdx', key_exchange: 'prefer' } as any);
        const policy = JSON.parse((mockNative.verify.mock.calls[0] as unknown[])[3] as string);
        expect(policy.key_exchange).toBe('require_hybrid');
    });

    it('is required to be post-quantum for every request to an enclave, whatever the caller passes', async () => {
        await post('app.example', 443, '/x', '{}', { a: 'b' });
        await request('GET', 'app.example', 443, '/x', '');
        await request('GET', 'app.example', 443, '/x', '', undefined, undefined, { app_id: 'a1' });
        await request('GET', 'app.example', 443, '/x', '', undefined, undefined, { trust: 'fleet', key_exchange: 'prefer' });
        await makeRaTlsFetch({ enclaveHost: 'app.example', platformFetch: jest.fn() as any })('https://app.example/y');
        for (const call of mockNative.requestWith.mock.calls as unknown[][]) {
            expect(optionsOf(call).key_exchange).toBe('require_hybrid');
        }
        expect(mockNative.requestWith).toHaveBeenCalledTimes(5);
        expect((mockNative.requestWith.mock.calls[0] as unknown[])[0]).toBe('POST');
        expect(optionsOf(mockNative.requestWith.mock.calls[2] as unknown[]).app_id).toBe('a1');
        await requestBytes('GET', 'app.example', 443, '/f', '');
        expect(optionsOf(mockNative.requestBytes.mock.calls[0] as unknown[]).key_exchange).toBe('require_hybrid');
        // The calls without options are never used: they would leave the key exchange to the library.
        expect(mockNative.request).not.toHaveBeenCalled();
        expect(mockNative.post).not.toHaveBeenCalled();
    });

    it('is left to prefer post-quantum for a host reached as an ordinary public-TLS site', async () => {
        await request('POST', 'privasys.id', 443, '/fido2/x', '{}', undefined, undefined, { attestation: 'none', trust: 'public' });
        expect(optionsOf(mockNative.requestWith.mock.calls[0] as unknown[])).toEqual({ attestation: 'none', trust: 'public', key_exchange: 'prefer' });
    });

    it('surfaces a refusal as its own kind', async () => {
        mockNative.requestWith.mockResolvedValueOnce(JSON.stringify({ error: 'no hybrid group', kind: 'classical_key_exchange' }));
        const e = await request('GET', 'app.example', 443, '/x', '').catch((x) => x);
        expect(e).toBeInstanceOf(RaTlsError);
        expect(e.kind).toBe('classical_key_exchange');
    });
});
