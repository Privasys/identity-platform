// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

jest.mock('react-native', () => ({ Platform: { OS: 'ios' } }));
jest.mock('../../modules/native-keys/src/index', () => ({
    mlDsaHolderKeysAvailable: jest.fn(async () => true),
    generateMlDsaHolderKey: jest.fn(async () => ({ publicKey: Buffer.alloc(1952, 5).toString('base64url') })),
    signMlDsaHolderKey: jest.fn(async () => ({ signature: Buffer.alloc(3309, 1).toString('base64url') })),
    deleteMlDsaHolderKey: jest.fn(async () => undefined),
}));

import { createHash } from 'crypto';

import * as NativeKeys from '../../modules/native-keys/src/index';
import { INTEROP_SD_HASH, makeInteropVector, showsInteropVector } from '@/services/interop-vector';

const nk = NativeKeys as unknown as Record<string, jest.Mock>;

describe('the ML-DSA interop vector', () => {
    it('is offered only in preview and development builds', () => {
        expect(showsInteropVector('preview')).toBe(true);
        expect(showsInteropVector('development')).toBe(true);
        for (const s of ['production', undefined, '', 'Preview', 'staging', 'demo']) expect(showsInteropVector(s)).toBe(false);
    });

    it('uses the sd_hash Auth SDK fixed', () => {
        expect(createHash('sha256').update('privasys-f5-interop-vector-1~').digest('base64url')).toBe(INTEROP_SD_HASH);
    });

    it('signs the fixed claims with a throwaway key, then deletes it', async () => {
        const v = await makeInteropVector(1700000000);
        const [h, p, s] = v.kb_jwt.split('.');
        expect(JSON.parse(Buffer.from(h, 'base64url').toString())).toEqual({ alg: 'ML-DSA-65', typ: 'kb+jwt' });
        expect(JSON.parse(Buffer.from(p, 'base64url').toString())).toEqual({ aud: 'app-1', nonce: 'nonce-1', iat: 1700000000, sd_hash: INTEROP_SD_HASH });
        expect(Buffer.from(s, 'base64url').length).toBe(3309);
        expect(v.jwk).toEqual({ alg: 'ML-DSA-65', kty: 'AKP', pub: Buffer.alloc(1952, 5).toString('base64url') });
        const id = nk.generateMlDsaHolderKey.mock.calls[0][0];
        expect(id).toMatch(/^privasys\.cred-holder\.mldsa65\.[0-9a-f]{32}$/);
        expect(nk.deleteMlDsaHolderKey).toHaveBeenCalledWith(id);
    });

    it('is refused on a phone without ML-DSA', async () => {
        nk.mlDsaHolderKeysAvailable.mockResolvedValueOnce(false);
        await expect(makeInteropVector()).rejects.toThrow('no ML-DSA');
    });
});
