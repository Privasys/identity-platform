// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Every connection requires the hybrid post-quantum key
 * exchange, privasys.id included; no host may fall back to a classical one
 * today. Checked on what reaches the native module, below every caller.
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

    it('is required to be post-quantum for privasys.id, reached with public trust, as the CLI requires it', async () => {
        await request('POST', 'privasys.id', 443, '/fido2/x', '{}', undefined, undefined, { attestation: 'none', trust: 'public' });
        expect(optionsOf(mockNative.requestWith.mock.calls[0] as unknown[])).toEqual({ attestation: 'none', trust: 'public', key_exchange: 'require_hybrid' });
    });

    it('is required to be post-quantum for any other host reached with public trust: no host may fall back today', async () => {
        for (const host of ['as.privasys.org', 'api.developer.privasys.org', 'PRIVASYS.ID.', 'example.com', 'id.privasys.id.example.com']) {
            await request('GET', host, 443, '/', '', undefined, undefined, { attestation: 'none', trust: 'public', key_exchange: 'prefer' });
        }
        for (const call of mockNative.requestWith.mock.calls as unknown[][]) {
            expect(optionsOf(call).key_exchange).toBe('require_hybrid');
        }
    });

    it('surfaces a refusal as its own kind', async () => {
        mockNative.requestWith.mockResolvedValueOnce(JSON.stringify({ error: 'no hybrid group', kind: 'classical_key_exchange' }));
        const e = await request('GET', 'app.example', 443, '/x', '').catch((x) => x);
        expect(e).toBeInstanceOf(RaTlsError);
        expect(e.kind).toBe('classical_key_exchange');
    });

    it('is refused on the connection screen with its own sentence, and no way to continue', () => {
        // Read as source: the screen and the step it renders, without React Native.
        const fs = jest.requireActual('fs') as typeof import('fs');
        const path = jest.requireActual('path') as typeof import('path');
        const step = fs.readFileSync(path.join(__dirname, '../hooks/useAttestationStep.ts'), 'utf8');
        const view = fs.readFileSync(path.join(__dirname, '../components/AttestationView.tsx'), 'utf8');
        expect(step).toContain("classicalKeyExchange: outcome.kind === 'classical_key_exchange'");
        expect(view).toContain("t('attestation.classicalKeyExchange')");
        expect(view).not.toMatch(/continueAnyway|connectAnyway/);
    });

    it('is required to be post-quantum when inspecting an enclave, fixed in the native code of both platforms', () => {
        const fs = jest.requireActual('fs') as typeof import('fs');
        const path = jest.requireActual('path') as typeof import('path');
        const read = (p: string) => fs.readFileSync(path.join(__dirname, '../../modules/native-ratls', p), 'utf8');
        const swift = read('ios/NativeRaTlsModule.swift');
        const jni = read('android/src/main/jni/ratls_jni.c');
        expect(swift).toContain('static let inspectOptions = "{\\"key_exchange\\":\\"require_hybrid\\"}"');
        expect(swift).toMatch(/ratls_inspect_with\(hostPtr, UInt16\(port\), pathPtr, optionsPtr\)/);
        expect(swift).toMatch(/ratls_inspect_with\(hostPtr, UInt16\(port\), nil, optionsPtr\)/);
        expect(jni).toContain('"{\\"key_exchange\\":\\"require_hybrid\\"}"');
        // The plain call, which leaves the key exchange to the library, is never made.
        expect(swift).not.toMatch(/ratls_inspect\(/);
        expect(jni.replace(/extern char \*ratls_inspect\(/, '')).not.toMatch(/ratls_inspect\(/);
    });
});
