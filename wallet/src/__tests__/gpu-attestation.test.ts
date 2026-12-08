// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * An enclave with a GPU (tdx-gpu evidence): its attestation must carry the
 * attestation service's GPU verdict, verified, or nothing is sent to it; and
 * once a full verification has said it has a GPU, a cached result never says
 * otherwise.
 */

const mockVerify = jest.fn();
jest.mock('@/utils/storage', () => ({ getItemAsync: jest.fn(async () => null), setItemAsync: jest.fn(async () => {}), deleteItemAsync: jest.fn() }));
jest.mock('@/services/demo/gate', () => ({ isDemo: () => false, demo: () => ({}) }));
jest.mock('../../modules/native-ratls/src/index', () => {
    class RaTlsError extends Error {}
    return { verify: (...a: unknown[]) => mockVerify(...a), inspect: jest.fn(), RaTlsError };
});

import { attestEnclave, gpuProblem, hasGpu } from '@/services/attestation';
import { useTrustedAppsStore, type TrustedApp } from '@/stores/trusted-apps';

const base = { valid: true, tee_type: 'tdx' as const, mrtd: 'aa', cert_subject: 'CN=x', cert_not_before: '', cert_not_after: '' };
const verdict = (over: Record<string, unknown> = {}) => ({
    verified: true,
    measurements_verified: true,
    status: 'ok',
    message: '',
    error: '',
    gpu_uuid: 'GPU-1',
    driver: '595.91.07',
    vbios: '96.00.AF.00.02',
    cc_environment: 'PRODUCTION',
    ...over,
});

describe('GPU attestation', () => {
    beforeEach(() => mockVerify.mockReset());

    it('passes a GPU enclave with a verified GPU', async () => {
        mockVerify.mockResolvedValue({ ...base, evidence_family: 'tdx-gpu', gpu: verdict() });
        const out = await attestEnclave('app.example:443', { tee: 'tdx', mode: 'challenge', attestationServerToken: 't' });
        expect(out.status).toBe('verified');
        expect(out.gpuRefused).toBeUndefined();
    });

    it('refuses a GPU enclave without a verdict, or with one not verified, with no override', async () => {
        for (const result of [
            { ...base, evidence_family: 'tdx-gpu' },
            { ...base, evidence_family: 'tdx-gpu', gpu: verdict({ verified: false, status: 'bad' }) },
        ]) {
            mockVerify.mockResolvedValue(result);
            const out = await attestEnclave('app.example:443', { tee: 'tdx', mode: 'challenge', attestationServerToken: 't' });
            expect(out).toMatchObject({ status: 'error', gpuRefused: true });
            expect(out.result).toBeUndefined();
        }
    });

    it('refuses a GPU enclave the service could not vouch for, first contact included', async () => {
        const { RaTlsError } = jest.requireMock('../../modules/native-ratls/src/index') as { RaTlsError: new (m: string) => Error };
        const fail = (kind: string, family?: string) => Object.assign(new RaTlsError('service down'), { kind, evidenceFamily: family });
        mockVerify.mockRejectedValue(fail('as_unreachable', 'tdx-gpu'));
        let out = await attestEnclave('app.example:443', { tee: 'tdx', mode: 'challenge', attestationServerToken: 't' });
        expect(out).toMatchObject({ status: 'error', gpuRefused: true });
        mockVerify.mockRejectedValue(fail('as_rejected', 'tdx-gpu'));
        out = await attestEnclave('app.example:443', { tee: 'tdx', mode: 'challenge', attestationServerToken: 't' });
        expect(out).toMatchObject({ status: 'error', gpuRefused: true });
        // Without a GPU, the recovery choices stay as they were.
        mockVerify.mockRejectedValue(fail('as_unreachable', 'tdx'));
        out = await attestEnclave('app.example:443', { tee: 'tdx', mode: 'challenge', attestationServerToken: 't' });
        expect(out.status).toBe('unreachable');
        expect(out.gpuRefused).toBeUndefined();
    });

    it('leaves an enclave without a GPU as it was', async () => {
        mockVerify.mockResolvedValue({ ...base, evidence_family: 'tdx' });
        const out = await attestEnclave('app.example:443', { tee: 'tdx', mode: 'challenge', attestationServerToken: 't' });
        expect(out.status).toBe('verified');
        expect(gpuProblem({ ...base, evidence_family: 'sgx' })).toBeNull();
    });

    it('knows about a GPU only from a full verification', () => {
        expect(hasGpu({ evidence_family: 'tdx-gpu' })).toBe(true);
        expect(hasGpu({ evidence_family: 'tdx' })).toBe(false);
        expect(hasGpu({})).toBeUndefined();
    });

    it('keeps "has a GPU" when a record is written from a cached result', () => {
        const app: TrustedApp = { rpId: 'cai.example', origin: 'cai.example', teeType: 'tdx', lastVerified: 1, credentialId: '' };
        const store = useTrustedAppsStore.getState();
        store.addOrUpdate({ ...app, gpu: true });
        // A cached result has no evidence family: gpu is undefined.
        store.addOrUpdate({ ...app, lastVerified: 2, gpu: hasGpu({}) });
        expect(useTrustedAppsStore.getState().getApp('cai.example')).toMatchObject({ gpu: true, lastVerified: 2 });
        // A full verification without a GPU is the evidence's word.
        store.addOrUpdate({ ...app, lastVerified: 3, gpu: hasGpu({ evidence_family: 'tdx' }) });
        expect(useTrustedAppsStore.getState().getApp('cai.example')?.gpu).toBe(false);
    });
});
