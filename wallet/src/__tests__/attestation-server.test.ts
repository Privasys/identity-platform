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
        const policy = mockVerify.mock.calls[0][2] as Record<string, unknown>;
        // The native library's built-in servers are the ones asked: the policy
        // names none, and carries only this phone's token for them.
        expect(policy).not.toHaveProperty('attestation_server');
        expect(policy.attestation_server_token).toBe('tok');
    });

    it('cannot be named by a caller', () => {
        const dir = path.join(__dirname, '..');
        const src = fs.readFileSync(path.join(dir, 'services/attestation.ts'), 'utf8');
        expect(src).not.toMatch(/attestationServer\?:/);
        expect(src).not.toMatch(/attestation_server:/);
        for (const f of ['services/kyc.ts', 'services/attribute-verifier.ts']) {
            expect(fs.readFileSync(path.join(dir, f), 'utf8')).not.toMatch(/attestationServer:/);
        }
    });

    it('has no way past a refusal on the approval screen', () => {
        // Every server must confirm: an unreachable server or a bad verdict
        // refuses, with no "continue anyway" and no override (2026-12-11).
        const view = fs.readFileSync(path.join(__dirname, '..', 'components/AttestationView.tsx'), 'utf8');
        expect(view).not.toMatch(/attestation\.(continueAnyway|connectAnyway|advancedWarning)/);
    });
});
