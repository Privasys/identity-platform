// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * After a phrase recovery, this phone shuts every other phone out of every
 * identity. An identity still open to them never takes this phone's passkey
 * (that would be an enrolment, which keeps theirs), and the securing runs
 * again until none is left.
 */

const mockStorage = new Map<string, string>();
jest.mock('@/utils/storage', () => ({
    getItemAsync: jest.fn(async (k: string) => mockStorage.get(k) ?? null),
    setItemAsync: jest.fn(async (k: string, v: string) => void mockStorage.set(k, v)),
    deleteItemAsync: jest.fn(async (k: string) => void mockStorage.delete(k)),
}));
jest.mock('expo-crypto', () => ({ getRandomBytes: (n: number) => new Uint8Array(n).fill(7) }));

type Identity = { rpId: string; userHandle: string; epoch: number };
const mockRegistry = () => ({
    identities: [
        { rpId: 'a.example', userHandle: 'id-a', epoch: 0 },
        { rpId: 'b.example', userHandle: 'id-b', epoch: 0 },
    ] as Identity[],
    devices: [{ id: 'me', name: 'New phone' }, { id: 'stolen', name: 'Old phone' }],
    revoked: [] as string[],
    epochs: [] as { n: number; secret: string }[],
});
jest.mock('@/services/devices', () => ({
    ensureDevice: jest.fn(async () => ({ id: 'me', secret: 'mine' })),
    syncRegistry: jest.fn(async () => mockRegistry()),
    emptyRegistry: () => ({ identities: [], devices: [], revoked: [], epochs: [] }),
    mergeRegistries: (a: any, b: any) => ({
        ...a,
        identities: a.identities.map((i: Identity) => b.identities.find((x: Identity) => x.userHandle === i.userHandle) ?? i),
        epochs: [...a.epochs, ...b.epochs],
    }),
    saveLocalRegistry: jest.fn(async () => undefined),
    storeRegistry: jest.fn(async () => undefined),
    revokeMessage: () => new Uint8Array(1),
    signWith: () => 'sig',
    deviceTagFor: () => 'tag',
    mainAccountUserId: (id: string) => id,
}));
const mockEnrolled: string[] = [];
jest.mock('@/services/identities', () => ({
    IDP_HOST: 'privasys.id',
    deriveRecoveryKey: () => ({ secretKey: new Uint8Array(32), publicKey: new Uint8Array(32) }),
    epochCandidates: jest.fn(async () => [null]),
    identityChallenge: jest.fn(async () => 'AA'),
    enrolIdentity: jest.fn(async (handle: string) => {
        mockEnrolled.push(handle);
        return 0;
    }),
    restoreIdentityIndex: jest.fn(),
    serverIdOf: (c: { userHandle: string }) => c.userHandle,
}));
const mockCredentials: { credentialId: string; origin: string; userHandle: string }[] = [];
jest.mock('@/stores/auth', () => ({
    useAuthStore: {
        getState: () => ({
            credentials: mockCredentials,
            addCredential: (c: { credentialId: string; userHandle: string }) => mockCredentials.push({ ...c, origin: 'privasys.id' }),
        }),
    },
}));
jest.mock('@/stores/profile', () => ({ useProfileStore: { getState: () => ({ profile: { pairwiseSeed: 'seed' } }) } }));
jest.mock('@/services/fido2', () => ({
    register: jest.fn(async (_host: string, _alias: string, _a: string, _n: string, handle: string) => ({
        credentialId: `cred-${handle}`,
        userHandle: handle,
        userName: 'n',
        serverRpId: 'privasys.id',
    })),
}));
jest.mock('@/services/privasys-id', () => ({ ensurePrivasysSession: jest.fn(async () => ({ sessionToken: 's', userId: 'u' })) }));
jest.mock('@/services/account-deletion', () => ({ cancelIdentityMarks: jest.fn(async () => undefined) }));
jest.mock('@/services/attributes', () => ({ profileName: () => 'Holder' }));
jest.mock('@/services/did', () => ({}));
jest.mock('@/services/device-locale', () => ({}));
jest.mock('@/services/notify-seal', () => ({ identitySealPub: () => 'pub' }));
jest.mock('@/services/profile-backup', () => ({}));
jest.mock('@/services/sovereign', () => ({}));
// The holder record is not this securing's: it changes in the recovery itself.
jest.mock('@/services/holder', () => ({}));
jest.mock('@/services/push-registration', () => ({ registerPushTokenWithIdp: jest.fn() }));
jest.mock('@/services/push-token', () => ({ getPushToken: () => null }));

import { dismissSecuring, getSecuringState, markSecurePending, onSecuringState, runPendingSecure } from '@/services/device-flows';

/** The identities privasys.id refuses to move, and every revoke it was sent. */
let refusing = new Set<string>();
let revokes: { user_id: string; keep_credential_id: string }[] = [];

beforeEach(() => {
    mockStorage.clear();
    mockEnrolled.length = 0;
    mockCredentials.length = 0;
    revokes = [];
    refusing = new Set();
    (global as any).fetch = jest.fn(async (_url: string, init: { body: string }) => {
        const body = JSON.parse(init.body);
        revokes.push(body);
        const status = refusing.has(body.user_id) ? 500 : 200;
        return { status, json: async () => ({}) };
    });
});

it('takes no passkey on an identity the old phones are still in, and runs again until none is left', async () => {
    await markSecurePending();
    refusing = new Set(['id-b']);

    const first = await runPendingSecure();
    expect(first?.failed).toBe(1);
    // Only the identity they are shut out of takes this phone's passkey.
    expect(mockEnrolled).toEqual(['id-a']);
    // Still asked for: the next start tries again.
    expect(mockStorage.get('privasys.devices.secure-pending')).toBe('1');

    refusing = new Set();
    revokes = [];
    const second = await runPendingSecure();
    expect(second?.failed).toBe(0);
    expect(mockEnrolled).toEqual(['id-a', 'id-b']);
    // The passkey this phone took last time is kept.
    expect(revokes.find((r) => r.user_id === 'id-a')?.keep_credential_id).toBe('cred-id-a');
    expect(mockStorage.has('privasys.devices.secure-pending')).toBe(false);
});

it('tells the holder which phones, how far, and whether any account is still open', async () => {
    await markSecurePending();
    const seen: string[] = [];
    const off = onSecuringState((s) => seen.push(s.phase));
    refusing = new Set(['id-b']);

    await runPendingSecure();
    expect(getSecuringState()).toMatchObject({ phase: 'open', phones: ['Old phone'], total: 2, failed: 1 });
    expect(seen[0]).toBe('running');

    // The retry finds the old phone gone from the registry, and still names it.
    refusing = new Set();
    await runPendingSecure();
    expect(getSecuringState()).toMatchObject({ phase: 'done', phones: ['Old phone'], failed: 0 });

    dismissSecuring();
    expect(getSecuringState().phase).toBe('idle');
    off();
});

it('runs once when asked twice at the same time', async () => {
    await markSecurePending();
    const [a, b] = await Promise.all([runPendingSecure(), runPendingSecure()]);
    expect(a).toBe(b);
    expect(revokes.filter((r) => r.user_id === 'id-a')).toHaveLength(1);
});

it('does nothing when no recovery asked for it', async () => {
    expect(await runPendingSecure()).toBeNull();
    expect(revokes).toHaveLength(0);
});
