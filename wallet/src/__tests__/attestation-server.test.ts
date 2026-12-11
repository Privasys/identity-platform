// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Privasys's attestation service is always the one asked: no caller of
 * attestEnclave can name another in its place.
 */

const mockVerify = jest.fn(async (..._args: unknown[]) => ({ tee_type: 'sgx' }));

jest.mock('../../modules/native-ratls/src/index', () => ({
    verify: (...args: unknown[]) => mockVerify(...args),
    RaTlsError: class RaTlsError extends Error {},
}));
jest.mock('@/services/demo/gate', () => ({ isDemo: () => false, demo: () => ({}) }));

import * as fs from 'fs';
import * as path from 'path';

import { AS_ENDPOINT, attestEnclave } from '../services/attestation';

describe('the attestation service', () => {
    it('is always Privasys', async () => {
        // A caller that still passes a server of its own is not heard.
        const opts = { tee: 'sgx', mode: 'deterministic', attestationServerToken: 'tok', attestationServer: 'https://as.example.com' };
        await attestEnclave('app.apps.privasys.org', opts as unknown as Parameters<typeof attestEnclave>[1]);
        expect(AS_ENDPOINT).toBe('https://as.privasys.org');
        expect(mockVerify).toHaveBeenCalledTimes(1);
        expect((mockVerify.mock.calls[0][2] as { attestation_server: string }).attestation_server).toBe(AS_ENDPOINT);
    });

    it('cannot be named by a caller', () => {
        const dir = path.join(__dirname, '..');
        const src = fs.readFileSync(path.join(dir, 'services/attestation.ts'), 'utf8');
        expect(src).not.toMatch(/attestationServer\?:/);
        expect(src).toMatch(/attestation_server: AS_ENDPOINT,/);
        for (const f of ['services/kyc.ts', 'services/attribute-verifier.ts']) {
            expect(fs.readFileSync(path.join(dir, f), 'utf8')).not.toMatch(/attestationServer:/);
        }
    });
});
