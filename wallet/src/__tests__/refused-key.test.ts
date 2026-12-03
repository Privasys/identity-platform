// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * A key whose session was ended (Access > Active Sessions) is refused until it
 * expires, up to a year on. Whatever sends one replaces it on the holder's next
 * act, once, and never asks for Face ID by itself. Run through the real key
 * code against a service, a Drive and a privasys.id that know what was ended.
 */

const mockStore = new Map<string, string>();
jest.mock('@/utils/storage', () => ({
    getItemAsync: jest.fn(async (k: string) => mockStore.get(k) ?? null),
    setItemAsync: jest.fn(async (k: string, v: string) => void mockStore.set(k, v)),
    deleteItemAsync: jest.fn(async (k: string) => void mockStore.delete(k)),
}));
jest.mock('@/services/demo/gate', () => ({ isDemo: () => false, demo: jest.fn() }));
jest.mock('@/stores/auth', () => ({
    useAuthStore: { getState: () => ({ getCredentialForRp: () => ({ credentialId: 'c1', keyAlias: 'k' }), privasysId: null }) },
}));
jest.mock('@/stores/settings', () => ({ useSettingsStore: { getState: () => ({ verificationMode: 'deterministic' }) } }));
const mockFaceId = jest.fn(async () => ({ sessionToken: 'wallet-session' }));
jest.mock('@/services/fido2', () => ({ authenticate: () => mockFaceId() }));
jest.mock('@/services/privasys-id', () => ({ ensurePrivasysSession: jest.fn() }));
jest.mock('@/services/platforms', () => ({
    DEFAULT_AUDIENCE: 'privasys-platform',
    audienceFor: async () => 'privasys-platform',
    knownAudiences: async () => ['privasys-platform'],
}));
jest.mock('@/services/app-attest', () => ({ getAttestationServerToken: async () => 'as' }));
const mockLeaf = { tee_type: 'tdx', custom_oids: [{ oid: 'app', value_hex: '11111111222243338444555555555555' }, { oid: 'digest', value_hex: 'aa' }] };
jest.mock('@/services/attestation', () => ({
    inspectAttestation: async () => mockLeaf,
    attestEnclave: async () => ({ status: 'verified', result: mockLeaf, mode: 'deterministic', challenged: false }),
}));
jest.mock('@/services/release-provenance', () => ({
    apiBasesForHost: () => ['https://api.example'],
    appIdFromOids: (oids?: { oid: string; value_hex: string }[]) => oids?.find((o) => o.oid === 'app')?.value_hex,
    OID_WORKLOAD_IMAGE_DIGEST: 'digest',
}));
jest.mock('@/services/drive-key-approval', () => ({ approvalNeeded: () => null }));
jest.mock('@/services/wia', () => ({ ensureWia: async () => null }));
let mockProofs = 0;
jest.mock('@/services/wallet-call', () => ({ walletCallHeaders: async () => ({ 'X-Privasys-Wallet-Proof': `proof-${++mockProofs}` }) }));
jest.mock('expo-file-system', () => ({ Directory: jest.fn(), File: jest.fn(), Paths: { cache: 'cache' } }));

interface Sent {
    host: string;
    appId?: string;
    method: string;
    path: string;
    key: string;
    headers: Record<string, string>;
    body?: string;
}
const mockSent: Sent[] = [];
const mockEnded = new Set<string>();
/** A service that refuses every key, for a reason of its own. */
let mockBroken = false;
/** The app that answers at Drive's name. */
let mockDriveApp = '';
const mockAnswer = (method: string, host: string, path: string, headers: Record<string, string>, body?: string, appId?: string) => {
    // As the library does: the wrong app is sent nothing.
    if (appId && appId.replace(/-/g, '') !== mockDriveApp) throw new Error('the host is another app');
    const key = headers.Authorization.replace('Bearer ', '');
    mockSent.push({ host, method, path, key, headers, body, appId });
    if (mockBroken || mockEnded.has(key)) return { status: 401, text: 'credential revoked' };
    const json = path.endsWith('/link-requests')
        ? { requests: [] }
        : path.includes('capabilities')
          ? { capability_id: 'cap-1', capabilities: [] }
          : path.includes('/root') || path.includes('/folders')
            ? { nodes: [] }
            : { id: 't1', status: 'ready', handle: 'h' };
    return { status: 200, text: JSON.stringify(json) };
};
jest.mock('../../modules/native-ratls/src/index', () => ({
    makeRaTlsFetch: (o: { appId?: string }) => async (url: string, init?: { method?: string; headers?: Record<string, string>; body?: string }) => {
        const u = new URL(url);
        const a = mockAnswer(init?.method ?? 'GET', u.hostname, u.pathname, init?.headers ?? {}, init?.body, o.appId);
        return new Response(a.text, { status: a.status });
    },
    requestBytes: async (method: string, host: string, _port: number, path: string, _body: string, headers: Record<string, string>, _ca?: string, o?: { app_id?: string }) => {
        const a = mockAnswer(method, host, path, headers, undefined, o?.app_id);
        return { status: a.status, body: new TextEncoder().encode(a.text) };
    },
}));

// The SDK is an ES module this runner cannot load: the same requests, made the
// same way (its token on each, through the fetch it was given).
interface MockOptions {
    baseUrl: string;
    token: string;
    fetch: typeof fetch;
}
jest.mock('@privasys/drive-sdk', () => {
    const connect = (o: MockOptions) => {
        const req = async (method: string, path: string, body?: string) => {
            const res = await o.fetch(`${o.baseUrl}${path}`, { method, body, headers: { Authorization: `Bearer ${o.token}` } });
            if (!res.ok) throw new Error(`${res.status} ${await res.text()}`);
            return res.json();
        };
        return {
            fetcher: o.fetch,
            ensurePersonalTenant: () => req('POST', '/v1/me/tenant'),
            provisionTenantKey: (r: unknown) => req('POST', '/v1/me/key', JSON.stringify(r)),
            listRoot: (t: string) => req('GET', `/v1/tenants/${t}/root`),
        };
    };
    return { DriveError: class DriveError extends Error {}, PrivasysDrive: { connect } };
}, { virtual: true });

import { createCapability, listCapabilities, NoKeyError, revokeCapability, type PendingCapability } from '@/services/capabilities';
import { clearDrive, currentDrive, decideShareRequest, ensureDrive, listShareRequests, rearmTenantKeyAt } from '@/services/drive';
import { listFolder, readFile } from '@/services/drive-files';

const DRIVE = '11111111-2222-4333-8444-555555555555';
const CONNECTOR = 'mail.example';
let minted = 0;
/** What privasys.id was asked to end: the session, and as whom. */
const revoked: { sid: string; bearer: string }[] = [];
const sidIn = (key: string) => JSON.parse(atob(key.split('.')[1])).sid as string;
const settle = () => new Promise((r) => setTimeout(r, 20));

/** The keys the calls to a host were made with, in order, without repeats in a row. */
const keysAt = (host: string) => mockSent.filter((s) => s.host === host).map((s) => s.key).filter((k, i, all) => k !== all[i - 1]);

beforeEach(() => {
    mockStore.clear();
    mockSent.length = 0;
    mockEnded.clear();
    mockBroken = false;
    mockDriveApp = '11111111222243338444555555555555';
    revoked.length = 0;
    mockFaceId.mockClear();
    minted = 0;
    clearDrive();
    jest.spyOn(console, 'warn').mockImplementation(() => undefined);
    global.fetch = jest.fn(async (url: string, init?: { headers?: Record<string, string>; body?: string }) => {
        const answer = (status: number, body: unknown) => new Response(JSON.stringify(body), { status });
        if (url.endsWith('/resolve')) return answer(200, { hostname: 'drive.example', image_digest: 'aa', image_oid: 'digest' });
        if (url.endsWith('/sessions/me')) return answer(mockEnded.has(init!.headers!.Authorization.replace('Bearer ', '')) ? 401 : 200, {});
        if (url.endsWith('/data-keys/grant')) return answer(200, { grant: 'g' });
        if (url.endsWith('/revoke')) {
            const bearer = init!.headers!.Authorization.replace('Bearer ', '');
            if (mockEnded.has(bearer) || bearer.startsWith('drive-')) return answer(401, {});
            revoked.push({ sid: url.split('/').at(-2)!, bearer });
            return answer(200, {});
        }
        if (url.endsWith('/api-keys')) {
            const aud = JSON.parse(init!.body!).audience.startsWith('app:') ? 'drive' : 'platform';
            const n = ++minted;
            return answer(201, { token: `${aud}-${n}.${btoa(JSON.stringify({ sid: `s${n}` }))}.sig`, expires_at: Math.floor(Date.now() / 1000) + 365 * 86400 });
        }
        throw new Error(`unexpected ${url}`);
    }) as unknown as typeof fetch;
});

describe("Drive's key", () => {
    /** An open Drive whose key has since been ended. */
    const openThenEnded = async () => {
        await ensureDrive();
        const [key] = keysAt('drive.example');
        mockEnded.add(key);
        mockSent.length = 0;
        mockFaceId.mockClear();
        return key;
    };

    it.each<[string, () => Promise<unknown>]>([
        ['the share requests', () => listShareRequests()],
        ['a decision', () => decideShareRequest('t1', 'r1', 'approve')],
        ['a folder', () => listFolder('t1')],
        ['a file', () => readFile('t1', 'f1')],
        ['the open connection, as a backup uses it', async () => (await ensureDrive())!.drive.listRoot('t1')],
        ['a re-arm', () => rearmTenantKeyAt({ host: 'drive.example', appId: DRIVE })],
    ])('is replaced once on a tap: %s', async (_n, act) => {
        const old = await openThenEnded();
        await act();
        const keys = keysAt('drive.example');
        expect(keys).toHaveLength(2);
        expect(keys[0]).toBe(old);
        expect(keys[1]).toMatch(/^drive-/);
        expect(mockFaceId).toHaveBeenCalledTimes(1);
        // And it stays replaced, the connection included.
        mockSent.length = 0;
        await (await ensureDrive())!.drive.listRoot('t1');
        await listFolder('t1');
        expect(keysAt('drive.example')).toEqual([keys[1]]);
        expect(mockFaceId).toHaveBeenCalledTimes(1);
    });

    it('is replaced when it was ended before the wallet connected', async () => {
        const old = await openThenEnded();
        clearDrive();
        expect(await ensureDrive()).toMatchObject({ tenant: { id: 't1' } });
        expect(keysAt('drive.example')[0]).toBe(old);
        expect(mockFaceId).toHaveBeenCalledTimes(1);
    });

    it.each<[string, () => Promise<unknown>]>([
        ['the share requests', () => listShareRequests({ interactive: false })],
        ['the open connection, as a backup uses it', async () => currentDrive()!.drive.listRoot('t1')],
        ['the same from a quiet caller', async () => (await ensureDrive({ interactive: false }))!.drive.listRoot('t1')],
    ])('is only dropped in the background: %s', async (_n, act) => {
        const old = await openThenEnded();
        await expect(act()).rejects.toThrow('no key for Drive');
        expect(keysAt('drive.example')).toEqual([old]);
        expect(mockFaceId).not.toHaveBeenCalled();
        // Not sent again by itself; the holder's next act makes a new one.
        mockSent.length = 0;
        await expect(act()).rejects.toThrow('no key for Drive');
        expect(mockSent).toEqual([]);
        await listFolder('t1');
        expect(mockFaceId).toHaveBeenCalledTimes(1);
    });

    it('is tried again once only', async () => {
        await ensureDrive();
        mockFaceId.mockClear();
        mockSent.length = 0;
        mockBroken = true;
        await expect(listFolder('t1')).rejects.toThrow('401');
        expect(mockSent).toHaveLength(2);
        expect(mockFaceId).toHaveBeenCalledTimes(1);
    });

    it.each<[string, () => Promise<unknown>]>([
        ['the share requests', () => listShareRequests()],
        ['a folder', () => listFolder('t1')],
        ['a file', () => readFile('t1', 'f1')],
        ['a backup', () => currentDrive()!.drive.listRoot('t1')],
        ['a grant over it', () => listCapabilities('drive.example')],
        ['a revocation there', () => revokeCapability('drive.example', 'cap-1')],
    ])('is sent to no other app that answers at its name: %s', async (_n, act) => {
        await ensureDrive();
        mockSent.length = 0;
        await act();
        expect(mockSent.length).toBeGreaterThan(0);
        for (const s of mockSent) expect(s.appId?.replace(/-/g, '')).toBe(mockDriveApp);
        mockSent.length = 0;
        mockDriveApp = '99999999222243338444555555555555';
        await expect(act()).rejects.toThrow('another app');
        expect(mockSent).toEqual([]);
    });

    it('is ended when it is dropped, whatever Drive refused it for, as the account whose key it is', async () => {
        await ensureDrive();
        const [key] = keysAt('drive.example');
        const platform = JSON.parse(mockStore.get('privasys.platform-token')!).token;
        mockBroken = true;
        await expect(listFolder('t1')).rejects.toThrow('401');
        await settle();
        expect(revoked).toEqual([{ sid: sidIn(key), bearer: platform }]);
    });

    it('is ended by the session that makes the new one when no platform key is kept', async () => {
        const old = await openThenEnded();
        mockStore.delete('privasys.platform-token');
        await listFolder('t1');
        await settle();
        expect(revoked).toEqual([{ sid: sidIn(old), bearer: 'wallet:wallet-session' }]);
        expect(mockFaceId).toHaveBeenCalledTimes(1);
    });

    it('waits for that session in the background, and asks for nothing', async () => {
        const old = await openThenEnded();
        mockStore.delete('privasys.platform-token');
        await expect(listShareRequests({ interactive: false })).rejects.toThrow('no key for Drive');
        await settle();
        expect(revoked).toEqual([]);
        expect(mockFaceId).not.toHaveBeenCalled();
        await listFolder('t1');
        await settle();
        expect(revoked).toEqual([{ sid: sidIn(old), bearer: 'wallet:wallet-session' }]);
    });

    it('is still replaced when it cannot be ended', async () => {
        await openThenEnded();
        const answers = (global.fetch as jest.Mock).getMockImplementation()!;
        (global.fetch as jest.Mock).mockImplementation(async (url: string, init: unknown) => {
            if (url.endsWith('/revoke')) throw new Error('offline');
            return answers(url, init);
        });
        await listFolder('t1');
        await settle();
        expect(mockFaceId).toHaveBeenCalledTimes(1);
    });

    it('goes to Drive alone', async () => {
        const drive = (await ensureDrive())!.drive as unknown as { fetcher: typeof fetch };
        mockSent.length = 0;
        await expect(drive.fetcher('https://other.example/v1')).rejects.toThrow('Drive alone');
        expect(mockSent).toEqual([]);
    });
});

describe('the platform key at a service', () => {
    const serviceUrl = `https://${CONNECTOR}/v1/capabilities`;
    const create = () =>
        createCapability({
            resourceHost: CONNECTOR,
            subjectAppId: DRIVE,
            expiresUnix: 1_900_000_000,
            pending: {
                nonce: 'n'.repeat(64),
                binding_pubkey: 'cHVi',
                service_url: serviceUrl,
                capability: { kind: 'mail.mailbox', permissions: ['read'], request: {} },
            } as unknown as PendingCapability,
        });
    const acts: [string, () => Promise<unknown>][] = [
        ['a grant', create],
        ['the list', () => listCapabilities(CONNECTOR, serviceUrl)],
        ['a revocation', () => revokeCapability(CONNECTOR, 'cap-1', serviceUrl)],
    ];
    const keptKey = async () => {
        await listCapabilities(CONNECTOR, serviceUrl);
        const [key] = keysAt(CONNECTOR);
        mockSent.length = 0;
        mockFaceId.mockClear();
        return key;
    };

    it.each(acts)('is replaced once on a tap when it was ended: %s', async (_n, act) => {
        const old = await keptKey();
        mockEnded.add(old);
        await act();
        expect(mockSent.map((s) => s.key)).toEqual([old, expect.stringMatching(/^platform-/)]);
        expect(mockFaceId).toHaveBeenCalledTimes(1);
    });

    it('sends the same grant again, with a proof of its own', async () => {
        mockEnded.add(await keptKey());
        expect(await create()).toMatchObject({ status: 'granted' });
        const [first, second] = mockSent;
        expect(second.body).toBe(first.body);
        expect(JSON.parse(second.body!).nonce).toBe('n'.repeat(64));
        const proof = (s: Sent) => s.headers['X-Privasys-Wallet-Proof'];
        expect(proof(first)).toMatch(/^proof-/);
        expect(proof(second)).toMatch(/^proof-/);
        expect(proof(second)).not.toBe(proof(first));
    });

    // Every service shares this key: one that refuses it for a reason of its
    // own must not cost the holder a Face ID, nor the others their key.
    it.each(acts)('is kept when privasys.id still accepts it: %s', async (_n, act) => {
        const key = await keptKey();
        mockBroken = true;
        await expect(act()).rejects.toThrow('401');
        expect(mockSent).toHaveLength(1);
        expect(mockFaceId).not.toHaveBeenCalled();
        mockBroken = false;
        await listCapabilities(CONNECTOR, serviceUrl);
        expect(mockSent[1].key).toBe(key);
        expect(revoked).toEqual([]);
    });

    it('is kept when privasys.id cannot be asked', async () => {
        const key = await keptKey();
        mockEnded.add(key);
        (global.fetch as jest.Mock).mockRejectedValueOnce(new Error('offline'));
        await expect(listCapabilities(CONNECTOR, serviceUrl)).rejects.toThrow('401');
        expect(mockFaceId).not.toHaveBeenCalled();
    });

    it('is only dropped in the background', async () => {
        const old = await keptKey();
        mockEnded.add(old);
        for (let i = 0; i < 2; i++) {
            await expect(listCapabilities(CONNECTOR, serviceUrl, { interactive: false })).rejects.toThrow(NoKeyError);
        }
        expect(mockSent.map((s) => s.key)).toEqual([old]);
        expect(mockFaceId).not.toHaveBeenCalled();
    });
});
