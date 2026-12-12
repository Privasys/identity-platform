// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Where adding, revoking and removing a phone meet the holder record: the
 * pairing code carries the new phone's keys, the transfer carries the record,
 * the add is kept only once sent, and a removal is signed before anything
 * else is asked of privasys.id. Without a record, the flows send what they
 * always sent.
 */

const mockStorage = new Map<string, string>();
jest.mock('@/utils/storage', () => ({
    getItemAsync: jest.fn(async (k: string) => mockStorage.get(k) ?? null),
    setItemAsync: jest.fn(async (k: string, v: string) => void mockStorage.set(k, v)),
    deleteItemAsync: jest.fn(async (k: string) => void mockStorage.delete(k)),
}));
jest.mock('expo-crypto', () => ({ getRandomBytes: (n: number) => new Uint8Array(n).fill(7) }));

const mockEvents: string[] = [];
const mockSealed: any[] = [];
const OTHER_HOLDER_ID = 'ab'.repeat(32);
const mockRegistry = () => ({
    identities: [] as { rpId: string; userHandle: string; epoch: number }[],
    devices: [
        { id: 'me', name: 'Mine', createdAt: 1, secret: 'm' },
        { id: 'other', name: 'Other', createdAt: 2, secret: 'o', holderDeviceId: OTHER_HOLDER_ID },
    ],
    revoked: [] as string[],
    epochs: [] as { n: number; secret: string }[],
});
jest.mock('@/services/devices', () => ({
    MAX_DEVICES: 5,
    ensureDevice: jest.fn(async () => ({ id: 'me', secret: 'm', name: 'Mine', createdAt: 1 })),
    syncRegistry: jest.fn(async () => mockRegistry()),
    loadEpochs: jest.fn(async () => []),
    sealTransfer: jest.fn((_key: string, payload: unknown) => {
        mockSealed.push(payload);
        return { senderPub: 'S', blob: 'B' };
    }),
    openTransfer: jest.fn(),
    pairingCode: () => '123 456',
    pairingKeys: () => ({ secretKey: new Uint8Array(32), publicKey: new Uint8Array(32) }),
    storeRegistry: jest.fn(async () => void mockEvents.push('registry')),
    saveLocalRegistry: jest.fn(async () => undefined),
    emptyRegistry: () => ({ identities: [], devices: [], revoked: [], epochs: [] }),
    mergeRegistries: (a: any) => a,
    deviceTagFor: () => 'tag',
    mainAccountUserId: (id: string) => id,
    revokeMessage: () => new Uint8Array(1),
    signWith: () => 'sig',
    remoteDevices: jest.fn(),
    XWING_ENC_LEN: 1120,
    keyMatchesHash: jest.fn((pk: Uint8Array, h: string) => pk.length === 1216 && h === 'match'),
    sealTransferV2: jest.fn((_slot: string, _pk: Uint8Array, payload: unknown) => {
        mockSealed.push(payload);
        return new Uint8Array(1130);
    }),
    openTransferV2: jest.fn(() => ({ v: 1, seed: 'seed', dataRoot: 'AAAA', ticket: 't', from: 'Old' })),
    pairingCodeV2: () => '654 321',
    // The check code a new device shows, from its whole link.
    linkText: (l: { slot: string; key: string }) => `${l.slot}/${l.key}`,
    pairingCheckCode: (link: string) => (link.startsWith('slot/') ? '111 222' : '999 999'),
    sameCode: (typed: string, code: string) => typed.replace(/\D/g, '') === code.replace(/\D/g, ''),
}));
const mockForgotten: string[] = [];
jest.mock('@/services/crypto', () => ({
    ...jest.requireActual('@/services/crypto'),
    xwing: {
        newKey: jest.fn(() => ({ handle: 'H', pk: new Uint8Array(1216).fill(2), expiresAt: 0 })),
        forget: jest.fn((h: string) => void mockForgotten.push(h)),
    },
}));
jest.mock('@/services/holder', () => ({
    prepareAddDevice: jest.fn(),
    pairingHolderKeys: jest.fn(),
    removeFromRecord: jest.fn(async (target: string | undefined, reason: string) => {
        mockEvents.push(`remove ${target} (${reason})`);
        return true;
    }),
    ownHolderDeviceId: jest.fn(async () => 'cd'.repeat(32)),
    adoptHolderRecord: jest.fn(async () => void mockEvents.push('adopt')),
}));
const mockIdp = { status: 200, openStatus: 200, v2Key: '' };
const mockCalls: { path: string; init: any }[] = [];
jest.mock('@/services/idp-json', () => ({
    idpJson: jest.fn(async (path: string, init: any = {}) => {
        mockEvents.push(`idp ${path}`);
        mockCalls.push({ path, init });
        if (path === '/devices/pair' && init.body?.includes('"version":2')) {
            return mockIdp.openStatus === 200
                ? { status: 200, body: { slot: 'slot', expires_in: 600, read_token: 'T' } }
                : { status: mockIdp.openStatus, body: {} };
        }
        if (path === '/devices/pair/slot/key') return { status: 200, body: { public_key: mockIdp.v2Key } };
        if (path === '/devices/pair/slot' && !init.method) return { status: 200, body: { version: 2, blob: 'AAAA' } };
        if (path === '/devices/enrol-ticket') return { status: 200, body: { ticket: 't' } };
        if (path === '/devices/pair') return { status: 200, body: { slot: 'slot', expires_in: 600 } };
        if (path === '/devices/enrol') return { status: 200, body: { user_id: 'u' } };
        return { status: mockIdp.status, body: {} };
    }),
}));
jest.mock('@/services/identities', () => ({
    IDP_HOST: 'privasys.id',
    deriveRecoveryKey: () => ({ secretKey: new Uint8Array(32), publicKey: new Uint8Array(32) }),
    epochCandidates: jest.fn(async () => [null]),
    identityChallenge: jest.fn(async () => 'AA'),
    enrolIdentity: jest.fn(),
    restoreIdentityIndex: jest.fn(async () => 0),
    serverIdOf: (c: { userHandle: string }) => c.userHandle,
}));
const mockAuth = {
    credentials: [] as unknown[],
    privasysId: { credentialId: 'own' } as unknown,
    setPrivasysId: jest.fn(),
    setRecoveryPhraseSaved: jest.fn(),
    setOnboarded: jest.fn(),
    addCredential: jest.fn(),
};
jest.mock('@/stores/auth', () => ({ useAuthStore: { getState: () => mockAuth } }));
const mockProfile = { profile: { pairwiseSeed: 'seed' } as unknown, createProfile: jest.fn() };
jest.mock('@/stores/profile', () => ({ useProfileStore: { getState: () => mockProfile } }));
jest.mock('@/services/privasys-id', () => ({ ensurePrivasysSession: jest.fn(async () => ({ sessionToken: 's', userId: 'u' })) }));
jest.mock('@/services/sovereign', () => ({
    ensureDataRoot: jest.fn(async () => new Uint8Array(32)),
    installDataRoot: jest.fn(async () => undefined),
}));
jest.mock('@/services/profile-backup', () => ({ collectContents: jest.fn(async () => ({})), restoreContents: jest.fn(async () => undefined) }));
jest.mock('@/services/fido2', () => ({
    register: jest.fn(async () => ({ credentialId: 'c', userId: 'u', sessionToken: 'st' })),
}));
jest.mock('@/services/did', () => ({
    ensureDeviceKey: jest.fn(async () => undefined),
    generateDid: jest.fn(async () => 'did:key:z'),
    generateCanonicalDid: jest.fn(async () => 'did:web:x'),
}));
jest.mock('@/services/device-locale', () => ({ getDeviceLocale: () => 'en-GB' }));
jest.mock('@/services/notify-seal', () => ({ identitySealPub: () => 'pub', mainAccountSealPub: () => 'pub' }));
jest.mock('@/services/push-registration', () => ({ registerPushTokenWithIdp: jest.fn() }));
jest.mock('@/services/push-token', () => ({ getPushToken: () => null }));
jest.mock('@/services/account-deletion', () => ({ cancelIdentityMarks: jest.fn(async () => undefined) }));
jest.mock('@/services/attributes', () => ({ profileName: () => 'Holder' }));

import {
    installTransfer,
    openPairing,
    removeThisPhone,
    revokeDevice,
    sendToNewPhone,
    waitForTransfer,
    type ReceivedTransfer,
} from '@/services/device-flows';
import { syncRegistry } from '@/services/devices';
import { addDeviceStarted, endAddDevice, pairingScanned, startAddDevice, ADD_DEVICE_WINDOW_MS } from '@/services/add-device-intent';
import type { PairingLink } from '@/services/devices';

/** The holder scanned this code with the wallet's own scanner. */
const scan = (link: PairingLink): PairingLink => {
    pairingScanned(link);
    return link;
};
import { ensurePrivasysSession } from '@/services/privasys-id';
import { bytesToBase64url } from '@/utils/encoding';
import { adoptHolderRecord, pairingHolderKeys, prepareAddDevice, removeFromRecord } from '@/services/holder';
import { deviceId } from '@/services/holder-record/ids';
import { hexToBytes } from '@/utils/encoding';

const CHECK = '111 222';
const KEYS = { approvalKey: 'A'.repeat(87), receiveKey: 'B'.repeat(87) };
const RECORD = { holderId: OTHER_HOLDER_ID, statements: [{ text: 't', signature: 's' }] };

beforeEach(() => {
    mockEvents.length = 0;
    mockSealed.length = 0;
    mockIdp.status = 200;
    mockIdp.openStatus = 200;
    mockIdp.v2Key = '';
    mockCalls.length = 0;
    mockForgotten.length = 0;
    mockProfile.profile = { pairwiseSeed: 'seed' };
    jest.clearAllMocks();
    // The holder chose "Add a device" on this phone, unless a test says otherwise.
    startAddDevice();
});

describe('adding a phone', () => {
    const nothingWent = () => {
        expect(ensurePrivasysSession).not.toHaveBeenCalled();
        expect(prepareAddDevice).not.toHaveBeenCalled();
        expect(mockSealed).toEqual([]);
        expect(mockCalls).toEqual([]);
    };

    it('sends nothing for a code or link when the holder did not choose "Add a device" on this phone', async () => {
        endAddDevice();
        await expect(sendToNewPhone(scan({ slot: 'slot', key: 'k', holderKeys: KEYS }), CHECK)).rejects.toMatchObject({ reason: 'not-started' });
        await expect(sendToNewPhone(scan({ slot: 'slot', key: 'match', v: 2 }), CHECK)).rejects.toMatchObject({ reason: 'not-started' });
        nothingWent();
    });

    it('sends nothing once the moment to add a device has passed', async () => {
        startAddDevice(Date.now() - ADD_DEVICE_WINDOW_MS - 1);
        await expect(sendToNewPhone(scan({ slot: 'slot', key: 'k', holderKeys: KEYS }), CHECK)).rejects.toMatchObject({ reason: 'not-started' });
        nothingWent();
    });

    it('sends nothing for a link that opened the wallet from outside, even inside "Add a device" and with the right code', async () => {
        // Started, but nothing scanned in the wallet: the link and its code came from elsewhere.
        await expect(sendToNewPhone({ slot: 'slot', key: 'k', holderKeys: KEYS }, CHECK)).rejects.toMatchObject({ reason: 'not-started' });
        await expect(sendToNewPhone({ slot: 'slot', key: 'match', v: 2 }, CHECK)).rejects.toMatchObject({ reason: 'not-started' });
        // Scanned one code, asked to send to another.
        scan({ slot: 'slot', key: 'scanned' });
        await expect(sendToNewPhone({ slot: 'slot', key: 'k' }, CHECK)).rejects.toMatchObject({ reason: 'not-started' });
        nothingWent();
        expect(addDeviceStarted()).toBe(true);
    });

    it('sends nothing when the code typed is not the one the new device shows', async () => {
        await expect(sendToNewPhone(scan({ slot: 'slot', key: 'k', holderKeys: KEYS }), '111 223')).rejects.toMatchObject({ reason: 'check' });
        await expect(sendToNewPhone(scan({ slot: 'elsewhere', key: 'k' }), CHECK)).rejects.toMatchObject({ reason: 'check' });
        await expect(sendToNewPhone(scan({ slot: 'slot', key: 'k' }), '')).rejects.toMatchObject({ reason: 'check' });
        nothingWent();
        // A wrong code does not end it: the holder can type it again.
        expect(addDeviceStarted()).toBe(true);
    });

    it('sends once for a confirmed code, and the next device needs "Add a device" again', async () => {
        (prepareAddDevice as jest.Mock).mockResolvedValue(null);
        await sendToNewPhone(scan({ slot: 'slot', key: 'k', holderKeys: KEYS }), CHECK);
        expect(mockSealed).toHaveLength(1);
        expect(addDeviceStarted()).toBe(false);
        await expect(sendToNewPhone(scan({ slot: 'slot', key: 'k', holderKeys: KEYS }), CHECK)).rejects.toMatchObject({ reason: 'not-started' });
        expect(mockSealed).toHaveLength(1);
    });

    it("puts the new phone's keys in its pairing code", async () => {
        (pairingHolderKeys as jest.Mock).mockResolvedValue(KEYS);
        expect((await openPairing()).holderKeys).toEqual(KEYS);
        (pairingHolderKeys as jest.Mock).mockResolvedValue(null);
        expect((await openPairing()).holderKeys).toBeNull();
    });

    it('sends what it always sent when the holder has no record', async () => {
        (prepareAddDevice as jest.Mock).mockResolvedValue(null);
        await sendToNewPhone(scan({ slot: 'slot', key: 'k', holderKeys: KEYS }), CHECK, 'Add a device');
        expect(prepareAddDevice).toHaveBeenCalledWith(KEYS, 'Add a device');
        expect(mockSealed[0]).not.toHaveProperty('holder');
    });

    it('sends the record with the new phone added, and keeps the add once it is sent', async () => {
        const commit = jest.fn(async () => undefined);
        (prepareAddDevice as jest.Mock).mockResolvedValue({ transfer: RECORD, commit });
        await sendToNewPhone(scan({ slot: 'slot', key: 'k', holderKeys: KEYS }), CHECK, 'Add a device');
        expect(mockSealed[0].holder).toEqual(RECORD);
        expect(commit).toHaveBeenCalledTimes(1);
    });

    it('sends nothing when the add cannot be signed into the record', async () => {
        (prepareAddDevice as jest.Mock).mockRejectedValueOnce(Object.assign(new Error('no keys'), { reason: 'new-phone-no-keys' }));
        await expect(sendToNewPhone(scan({ slot: 'slot', key: 'k' }), CHECK, 'Add a device')).rejects.toMatchObject({ reason: 'new-phone-no-keys' });
        expect(mockSealed).toEqual([]);
        expect(mockEvents.filter((e) => e.startsWith('idp /devices/pair/'))).toEqual([]);
    });

    it('keeps no add when the send failed', async () => {
        const commit = jest.fn(async () => undefined);
        (prepareAddDevice as jest.Mock).mockResolvedValue({ transfer: RECORD, commit });
        mockIdp.status = 404;
        await expect(sendToNewPhone(scan({ slot: 'slot', key: 'k', holderKeys: KEYS }), CHECK)).rejects.toMatchObject({ reason: 'expired' });
        expect(commit).not.toHaveBeenCalled();
    });

    it('lets the new phone keep the record it was sent, and installs as before without one', async () => {
        const received = (holder?: unknown) =>
            ({
                code: '123 456',
                from: 'Mine',
                payload: {
                    v: 1,
                    seed: 'seed',
                    dataRoot: 'AAAA',
                    epochs: [],
                    registry: mockRegistry(),
                    contents: {},
                    ticket: 't',
                    from: 'Mine',
                    ...(holder ? { holder } : {}),
                },
            }) as unknown as ReceivedTransfer;
        mockProfile.profile = null;
        await installTransfer(received(RECORD));
        expect(adoptHolderRecord).toHaveBeenCalledWith(RECORD);

        (adoptHolderRecord as jest.Mock).mockClear();
        mockProfile.profile = null;
        await installTransfer(received());
        expect(adoptHolderRecord).not.toHaveBeenCalled();

        // A record that does not hold leaves the phone unpinned, and installed.
        mockProfile.profile = null;
        (adoptHolderRecord as jest.Mock).mockRejectedValueOnce(new Error('bad record'));
        const warn = jest.spyOn(console, 'warn').mockImplementation(() => undefined);
        await expect(installTransfer(received(RECORD))).resolves.toBeDefined();
        warn.mockRestore();
    });
});

describe('removing a phone', () => {
    it('removes another phone from the record before asking privasys.id', async () => {
        await revokeDevice({ id: 'other', name: 'Other', createdAt: 2, secret: 'o' }, undefined, 'Remove device');
        expect(mockEvents[0]).toBe(`remove ${OTHER_HOLDER_ID} (Remove device)`);
        expect(mockEvents).toContain('idp /devices/revoke');
    });

    it('asks privasys.id nothing when Face ID is dismissed', async () => {
        (removeFromRecord as jest.Mock).mockRejectedValueOnce(Object.assign(new Error('cancelled'), { code: 'ERR_APPROVAL_CANCELLED' }));
        await expect(revokeDevice({ id: 'other', name: 'Other', createdAt: 2, secret: 'o' })).rejects.toThrow('cancelled');
        expect(mockEvents.filter((e) => e.startsWith('idp'))).toEqual([]);
    });

    it('removes this phone from the record first when it leaves', async () => {
        await removeThisPhone('Remove this device');
        expect(mockEvents[0]).toBe(`remove ${'cd'.repeat(32)} (Remove this device)`);
        expect(mockEvents).toContain('registry');
    });

    it('names a phone in the record by the keys it published when it noted no device_id', async () => {
        const approval = '04' + '5a'.repeat(64);
        (syncRegistry as jest.Mock).mockResolvedValueOnce({
            ...mockRegistry(),
            devices: [
                { id: 'me', name: 'Mine', createdAt: 1, secret: 'm' },
                { id: 'third', name: 'Third', createdAt: 3, secret: 't', holderKeys: { approvalKey: approval, receiveKey: '04' + '6b'.repeat(64) } },
            ],
        });
        await revokeDevice({ id: 'third', name: 'Third', createdAt: 3, secret: 't' }, undefined, 'Remove device');
        expect(mockEvents[0]).toBe(`remove ${deviceId(hexToBytes(approval))} (Remove device)`);
    });

    it('changes nothing when the removal from the record does not go through (Face ID dismissed)', async () => {
        const cancelled = Object.assign(new Error('dismissed'), { code: 'ERR_APPROVAL_CANCELLED' });
        (removeFromRecord as jest.Mock).mockRejectedValueOnce(cancelled);
        await expect(revokeDevice({ id: 'other', name: 'Other', createdAt: 2, secret: 'o' })).rejects.toBe(cancelled);
        (removeFromRecord as jest.Mock).mockRejectedValueOnce(cancelled);
        await expect(removeThisPhone('Remove this device')).rejects.toBe(cancelled);
        expect(mockEvents.filter((e) => e.startsWith('idp') || e === 'registry')).toEqual([]);
    });
});

describe('adding a phone with pairing v2 (X-Wing)', () => {
    const PK = bytesToBase64url(new Uint8Array(1216).fill(2));

    it("opens a v2 slot with the key, and the code carries the key's hash and a handle, not the key", async () => {
        (pairingHolderKeys as jest.Mock).mockResolvedValue(null);
        const p = await openPairing(2);
        const post = mockCalls.find((c) => c.path === '/devices/pair')!;
        expect(JSON.parse(post.init.body)).toEqual({ version: 2, public_key: PK });
        expect(p).toMatchObject({ version: 2, handle: 'H', readToken: 'T' });
        expect(p.publicKey).toHaveLength(43);
        expect(p.secretKey).toBeUndefined();
    });

    it('forgets the key when the slot could not be opened', async () => {
        (pairingHolderKeys as jest.Mock).mockResolvedValue(null);
        mockIdp.openStatus = 500;
        await expect(openPairing(2)).rejects.toMatchObject({ reason: 'network' });
        expect(mockForgotten).toEqual(['H']);
    });

    it("refuses a key that is not the code's before asking for anything or sealing", async () => {
        mockIdp.v2Key = PK;
        await expect(sendToNewPhone(scan({ slot: 'slot', key: 'other', v: 2 }), CHECK)).rejects.toMatchObject({ reason: 'not-ours' });
        expect(ensurePrivasysSession).not.toHaveBeenCalled();
        expect(mockSealed).toEqual([]);
        expect(mockCalls.some((c) => c.init.method === 'PUT')).toBe(false);
    });

    it('sends a v2 transfer, with no key of its own, to the slot whose key matched', async () => {
        mockIdp.v2Key = PK;
        (prepareAddDevice as jest.Mock).mockResolvedValue(null);
        const sent = await sendToNewPhone(scan({ slot: 'slot', key: 'match', v: 2 }), CHECK);
        const put = mockCalls.find((c) => c.init.method === 'PUT')!;
        const body = JSON.parse(put.init.body);
        expect(body.version).toBe(2);
        expect(body).not.toHaveProperty('sender_public_key');
        expect(sent.code).toBe('654 321');
    });

    it("reads with the slot's token and forgets the key once the transfer is open", async () => {
        (pairingHolderKeys as jest.Mock).mockResolvedValue(null);
        const p = await openPairing(2);
        const r = await waitForTransfer(p);
        const read = mockCalls.find((c) => c.path === '/devices/pair/slot' && !c.init.method)!;
        expect(read.init.headers).toEqual({ 'X-Pairing-Token': 'T' });
        expect(r.code).toBe('654 321');
        expect(mockForgotten).toEqual(['H']);
    });

    it('forgets the key when the wait is given up', async () => {
        (pairingHolderKeys as jest.Mock).mockResolvedValue(null);
        const p = await openPairing(2);
        await expect(waitForTransfer(p, { aborted: true })).rejects.toMatchObject({ reason: 'expired' });
        expect(mockForgotten).toEqual(['H']);
    });
});
