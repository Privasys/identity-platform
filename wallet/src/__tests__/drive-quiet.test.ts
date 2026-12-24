// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Opening Access reads the share requests waiting at Drive. The holder asked
 * for nothing, so that connection asks for nothing: no Face ID, no approval.
 */

const DRIVE = '11111111-2222-4333-8444-555555555555';
const OTHER = '99999999-2222-4333-8444-555555555555';
/** What each host shows: to the inspection, and to the verification. */
type Shown = { app?: string; digest?: string };
let mockHosts: Record<string, { inspected: Shown; verified: Shown }> = {};
const mockOids = (s: Shown) => {
    const oids = [
        ...(s.app ? [{ oid: 'app', value_hex: s.app }] : []),
        ...(s.digest ? [{ oid: 'digest', value_hex: s.digest }] : []),
    ];
    // As the native side does: no extensions, no field.
    return oids.length ? { custom_oids: oids } : {};
};
const mockRemember = jest.fn(async (_host: string, _appId: string) => undefined);
const mockCached = jest.fn(async (_appId: string): Promise<string | null> => null);
const mockMint = jest.fn(async (_appId?: string) => 'drive-key');
const mockCall = jest.fn();
jest.mock('@/services/platform-token', () => ({
    attestedDrive: jest.fn(async () => ({ host: 'drive.example', appId: '11111111-2222-4333-8444-555555555555' })),
    cachedDriveToken: (appId: string) => mockCached(appId),
    callWithDriveKey: async (appId: string, call: (t: string) => Promise<Response>, o: { interactive: boolean }) => {
        const token = o.interactive ? await mockMint(appId) : await mockCached(appId);
        return token ? { res: await call(token), token } : null;
    },
    callWithPlatformToken: (...a: unknown[]) => mockCall(...a),
    rememberAttestedDrive: (h: string, a: string) => mockRemember(h, a),
    rememberDriveHost: jest.fn(async () => undefined),
}));
const mockProvision = jest.fn();
type MockOptions = { token: string; baseUrl: string; fetch: (url: string) => Promise<unknown> };
const mockConnect = jest.fn((o: MockOptions) => ({
    ensurePersonalTenant: async () => {
        await o.fetch(`${o.baseUrl}/v1/me/tenant`);
        return { id: 't1' };
    },
    provisionTenantKey: mockProvision,
}));
jest.mock('@privasys/drive-sdk', () => ({
    PrivasysDrive: { connect: (o: MockOptions) => mockConnect(o) },
    DriveError: class DriveError extends Error {
        status = 409;
    },
}), { virtual: true });
jest.mock('@/services/app-attest', () => ({ getAttestationServerToken: jest.fn(async () => 'as') }));
const mockInspect = jest.fn(async (host: string) => ({ tee_type: 'tdx', ...mockOids(mockHosts[host].inspected) }));
jest.mock('@/services/attestation', () => ({
    inspectAttestation: (h: string) => mockInspect(h),
    attestEnclave: jest.fn(async (h: string) => ({ status: 'verified', result: mockOids(mockHosts[h].verified), mode: 'deterministic', challenged: false })),
}));
jest.mock('@/services/release-provenance', () => ({
    apiBasesForHost: () => ['https://api.example'],
    appIdFromOids: (oids?: { oid: string; value_hex: string }[]) => oids?.find((o) => o.oid === 'app')?.value_hex,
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
/** The keys sent, and where. */
const mockSent: string[] = [];
jest.mock('../../modules/native-ratls/src/index', () => ({
    makeRaTlsFetch: () => async (url: string, init: { headers: { Authorization: string } }) => {
        mockSent.push(`${new URL(url).hostname} ${init.headers.Authorization}`);
        return { ok: true, status: 200, json: async () => ({ requests: [] }) };
    },
}));

import { DriveError } from '@privasys/drive-sdk';
import { attestDrive, clearDrive, driveFetchAt, ensureDrive, rearmTenantKeyAt } from '@/services/drive';

/** A quiet read from Drive, as a background caller makes one. */
async function quietRead(): Promise<{ tenantId: string; requests: unknown[] }> {
    const s = await ensureDrive({ interactive: false });
    if (!s) throw new Error('no drive');
    const res = await driveFetchAt(s.origin, s.appId, false)(`https://${s.origin}/v1/tenants/${s.tenant.id}/link-requests`);
    const j = (await res.json()) as { requests?: unknown[] };
    return { tenantId: s.tenant.id, requests: j.requests ?? [] };
}

const needsApproval = () => new (DriveError as unknown as new (m: string) => Error)('approval needed');

beforeEach(() => {
    clearDrive();
    jest.clearAllMocks();
    mockSent.length = 0;
    const real = { app: DRIVE, digest: 'aa' };
    mockHosts = { 'drive.example': { inspected: real, verified: real } };
    mockMint.mockResolvedValue('drive-key');
    mockCached.mockResolvedValue(null);
    mockProvision.mockReset().mockResolvedValue({ status: 'ready', handle: 'h' });
    mockCall.mockResolvedValue({ res: { ok: true, json: async () => ({}) }, token: 'p' });
    (global as any).fetch = jest.fn(async () => ({
        ok: true,
        json: async () => ({ hostname: 'drive.example', image_digest: 'aa', image_oid: 'digest' }),
    }));
});

it('without a key on this phone, does not reach Drive at all', async () => {
    await expect(quietRead()).rejects.toThrow('no key');
    expect(mockInspect).not.toHaveBeenCalled();
    expect(mockMint).not.toHaveBeenCalled();
    expect(mockCall).not.toHaveBeenCalled();
});

it('with one, reads and mints nothing', async () => {
    mockCached.mockResolvedValue('kept');
    expect(await quietRead()).toEqual({ tenantId: 't1', requests: [] });
    expect(new Set(mockSent)).toEqual(new Set(['drive.example Bearer kept']));
    expect(mockMint).not.toHaveBeenCalled();
    expect(mockCall.mock.calls[0][1]).toMatchObject({ interactive: false });
});

it("a host that answers as another app never gets Drive's key, quietly or on a tap", async () => {
    const other = { app: OTHER, digest: 'aa' };
    mockHosts['drive.example'] = { inspected: other, verified: other };
    mockCached.mockImplementation(async (id) => (id === DRIVE ? 'drive-key' : null));
    mockMint.mockImplementation(async (id) => `key ${id}`);
    await expect(quietRead()).rejects.toThrow('no key');
    expect(mockSent).toEqual([]);
    expect(await ensureDrive()).toMatchObject({ appId: OTHER });
    expect(mockSent).toEqual([`drive.example Bearer key ${OTHER}`]);
    expect(mockMint).not.toHaveBeenCalledWith(DRIVE);
});

describe('attestDrive records only what it verified', () => {
    /** What the control plane answers from now on. */
    const published = ([hostname, image_digest]: [string, string]) => {
        (global.fetch as jest.Mock).mockImplementation(async () => ({
            ok: true,
            json: async () => ({ hostname, image_digest, image_oid: 'digest' }),
        }));
    };
    // resolveDrive keeps its answer for the session: start each from a forced one.
    const stale = async () => {
        published(['drive.example', 'aa']);
        await attestDrive();
        clearDrive();
        mockRemember.mockClear();
    };

    it('follows an upgrade of the real Drive', async () => {
        await stale();
        const next = { app: DRIVE, digest: 'bb' };
        mockHosts['drive.example'] = { inspected: next, verified: next };
        published(['drive.example', 'bb']);
        expect((await attestDrive()).appId).toBe(DRIVE);
        expect(mockRemember).toHaveBeenCalledWith('drive.example', DRIVE);
        published(['drive.example', 'aa']);
        const real = { app: DRIVE, digest: 'aa' };
        mockHosts['drive.example'] = { inspected: real, verified: real };
        await attestDrive();
    });

    it('a second answer naming another host is looked at itself', async () => {
        await stale();
        const other = { app: OTHER, digest: 'cc' };
        // Drive moved on, so the first look fails and the wallet asks again.
        mockHosts['drive.example'].inspected = { app: DRIVE, digest: 'bb' };
        mockHosts['evil.example'] = { inspected: other, verified: other };
        published(['evil.example', 'bb']);
        await expect(attestDrive()).rejects.toThrow('published build');
        expect(mockRemember).not.toHaveBeenCalled();
        published(['drive.example', 'aa']);
        mockHosts['drive.example'].inspected = { app: DRIVE, digest: 'aa' };
        await attestDrive();
    });

    it.each<[string, Shown]>([
        ['another enclave', { app: OTHER, digest: 'cc' }],
        ['no extensions', {}],
        ['no app id', { digest: 'aa' }],
        ['no digest', { app: DRIVE }],
    ])("a host that shows Drive to the inspection and %s to the verification is refused", async (_n, verified) => {
        mockHosts['drive.example'].verified = verified;
        await expect(attestDrive()).rejects.toThrow('verified Drive enclave');
        expect(mockRemember).not.toHaveBeenCalled();
        await expect(ensureDrive()).rejects.toThrow('verified Drive enclave');
        expect(mockMint).not.toHaveBeenCalled();
    });

    it('names the app that was verified, not the one inspected', async () => {
        mockHosts['drive.example'].verified = { app: OTHER, digest: 'aa' };
        expect((await attestDrive()).appId).toBe(OTHER);
        expect(mockRemember).toHaveBeenCalledWith('drive.example', OTHER);
    });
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
