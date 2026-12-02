// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Opening Access reads the share requests waiting at Drive. The holder asked
 * for nothing, so that connection asks for nothing: no Face ID, no approval.
 */

const DRIVE = '11111111-2222-4333-8444-555555555555';
let mockAppId = '11111111-2222-4333-8444-555555555555';
const mockCached = jest.fn(async (_appId: string): Promise<string | null> => null);
const mockMint = jest.fn(async (_appId?: string) => 'drive-key');
const mockCall = jest.fn();
jest.mock('@/services/platform-token', () => ({
    attestedDrive: jest.fn(async () => ({ host: 'drive.example', appId: '11111111-2222-4333-8444-555555555555' })),
    cachedDriveToken: (appId: string) => mockCached(appId),
    getDriveToken: (appId?: string) => mockMint(appId),
    callWithPlatformToken: (...a: unknown[]) => mockCall(...a),
    rememberAttestedDrive: jest.fn(async () => undefined),
    rememberDriveHost: jest.fn(async () => undefined),
}));
const mockProvision = jest.fn();
const mockConnect = jest.fn((_opts: { token: string }) => ({
    ensurePersonalTenant: async () => ({ id: 't1' }),
    provisionTenantKey: mockProvision,
}));
jest.mock('@privasys/drive-sdk', () => ({
    PrivasysDrive: { connect: (o: { token: string }) => mockConnect(o) },
    DriveError: class DriveError extends Error {
        status = 409;
    },
}), { virtual: true });
jest.mock('@/services/app-attest', () => ({ getAttestationServerToken: jest.fn(async () => 'as') }));
const mockInspect = jest.fn(async () => ({ tee_type: 'tdx', custom_oids: [{ oid: 'digest', value_hex: 'aa' }] }));
jest.mock('@/services/attestation', () => ({
    inspectAttestation: () => mockInspect(),
    attestEnclave: jest.fn(async () => ({ status: 'verified', result: {}, mode: 'deterministic', challenged: false })),
}));
jest.mock('@/services/release-provenance', () => ({
    apiBasesForHost: () => ['https://api.example'],
    appIdFromOids: () => mockAppId,
    OID_WORKLOAD_IMAGE_DIGEST: 'digest',
}));
const mockObtain = jest.fn(async () => 'approval');
jest.mock('@/services/drive-key-approval', () => ({
    approvalNeeded: () => ({ handle: 'h' }),
    obtainApproval: () => mockObtain(),
    refusalFor: () => null,
}));
jest.mock('@/services/platforms', () => ({ audienceFor: jest.fn(async () => 'privasys-platform') }));
jest.mock('@/stores/settings', () => ({ useSettingsStore: { getState: () => ({ verificationMode: 'deterministic' }) } }));
jest.mock('@/services/demo/gate', () => ({ isDemo: () => false, demo: jest.fn() }));
jest.mock('../../modules/native-ratls/src/index', () => ({
    makeRaTlsFetch: () => async () => ({ ok: true, json: async () => ({ requests: [] }) }),
}));

import { DriveError } from '@privasys/drive-sdk';
import { clearDrive, ensureDrive, listShareRequests, rearmTenantKeyAt } from '@/services/drive';

const needsApproval = () => new (DriveError as unknown as new (m: string) => Error)('approval needed');

beforeEach(() => {
    clearDrive();
    jest.clearAllMocks();
    mockAppId = DRIVE;
    mockCached.mockResolvedValue(null);
    mockProvision.mockReset().mockResolvedValue({ status: 'ready', handle: 'h' });
    mockCall.mockResolvedValue({ res: { ok: true, json: async () => ({}) }, token: 'p' });
    (global as any).fetch = jest.fn(async () => ({
        ok: true,
        json: async () => ({ hostname: 'drive.example', image_digest: 'aa', image_oid: 'digest' }),
    }));
});

it('without a key on this phone, does not reach Drive at all', async () => {
    await expect(listShareRequests({ interactive: false })).rejects.toThrow('no key');
    expect(mockInspect).not.toHaveBeenCalled();
    expect(mockMint).not.toHaveBeenCalled();
    expect(mockCall).not.toHaveBeenCalled();
});

it('with one, reads the requests and mints nothing', async () => {
    mockCached.mockResolvedValue('kept');
    expect(await listShareRequests({ interactive: false })).toEqual({ tenantId: 't1', requests: [] });
    expect(mockConnect.mock.calls[0][0].token).toBe('kept');
    expect(mockMint).not.toHaveBeenCalled();
    expect(mockCall.mock.calls[0][1]).toMatchObject({ interactive: false });
});

it("a host that answers as another app never gets Drive's key, quietly or on a tap", async () => {
    mockAppId = '99999999-2222-4333-8444-555555555555';
    mockCached.mockImplementation(async (id) => (id === DRIVE ? 'drive-key' : null));
    mockMint.mockImplementation(async (id) => `key ${id}`);
    await expect(listShareRequests({ interactive: false })).rejects.toThrow('no key');
    expect(mockConnect).not.toHaveBeenCalled();
    expect(await ensureDrive()).toMatchObject({ appId: mockAppId });
    expect(mockConnect.mock.calls[0][0].token).toBe(`key ${mockAppId}`);
    expect(mockMint).not.toHaveBeenCalledWith(DRIVE);
});

it('never opens an approval card by itself, and does on a tap', async () => {
    mockCached.mockResolvedValue('kept');
    mockProvision.mockRejectedValueOnce(needsApproval()).mockRejectedValueOnce(needsApproval());
    await expect(ensureDrive({ interactive: false })).rejects.toThrow('approval needed');
    expect(mockObtain).not.toHaveBeenCalled();
    expect(await ensureDrive()).toMatchObject({ tenant: { id: 't1' } });
    expect(mockObtain).toHaveBeenCalledTimes(1);
});

it('a tap while a quiet connection is under way connects, whatever became of it', async () => {
    const quiet = ensureDrive({ interactive: false });
    const tapped = ensureDrive();
    await expect(quiet).rejects.toThrow('no key');
    expect(await tapped).toMatchObject({ origin: 'drive.example' });
    expect(mockMint).toHaveBeenCalledWith(DRIVE);
});

it("re-arms another Drive with that Drive's own key", async () => {
    await rearmTenantKeyAt({ host: 'other.example', appId: 'other-app' });
    expect(mockMint).toHaveBeenCalledWith('other-app');
});
