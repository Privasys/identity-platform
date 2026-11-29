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
}));
jest.mock('@/services/holder', () => ({
    prepareAddDevice: jest.fn(),
    pairingHolderKeys: jest.fn(),
    removeFromRecord: jest.fn(async (target: string | undefined, reason: string, phrase?: string) => {
        mockEvents.push(`remove ${target} (${reason})${phrase ? ' with the phrase' : ''}`);
        return true;
    }),
    ownHolderDeviceId: jest.fn(async () => 'cd'.repeat(32)),
    adoptHolderRecord: jest.fn(async () => void mockEvents.push('adopt')),
}));
const mockIdp = { status: 200 };
jest.mock('@/services/idp-json', () => ({
    idpJson: jest.fn(async (path: string) => {
        mockEvents.push(`idp ${path}`);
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
    type ReceivedTransfer,
} from '@/services/device-flows';
import { syncRegistry } from '@/services/devices';
import { adoptHolderRecord, pairingHolderKeys, prepareAddDevice, removeFromRecord } from '@/services/holder';
import { deviceId } from '@/services/holder-record/ids';
import { hexToBytes } from '@/utils/encoding';

const KEYS = { approvalKey: 'A'.repeat(87), receiveKey: 'B'.repeat(87) };
const RECORD = { holderId: OTHER_HOLDER_ID, statements: [{ text: 't', signature: 's' }] };

beforeEach(() => {
    mockEvents.length = 0;
    mockSealed.length = 0;
    mockIdp.status = 200;
    mockProfile.profile = { pairwiseSeed: 'seed' };
    jest.clearAllMocks();
});

describe('adding a phone', () => {
    it("puts the new phone's keys in its pairing code", async () => {
        (pairingHolderKeys as jest.Mock).mockResolvedValue(KEYS);
        expect((await openPairing()).holderKeys).toEqual(KEYS);
        (pairingHolderKeys as jest.Mock).mockResolvedValue(null);
        expect((await openPairing()).holderKeys).toBeNull();
    });

    it('sends what it always sent when the holder has no record', async () => {
        (prepareAddDevice as jest.Mock).mockResolvedValue(null);
        await sendToNewPhone({ slot: 'slot', key: 'k', holderKeys: KEYS }, 'Add a device');
        expect(prepareAddDevice).toHaveBeenCalledWith(KEYS, 'Add a device');
        expect(mockSealed[0]).not.toHaveProperty('holder');
    });

    it('sends the record with the new phone added, and keeps the add once it is sent', async () => {
        const commit = jest.fn(async () => undefined);
        (prepareAddDevice as jest.Mock).mockResolvedValue({ transfer: RECORD, commit });
        await sendToNewPhone({ slot: 'slot', key: 'k', holderKeys: KEYS }, 'Add a device');
        expect(mockSealed[0].holder).toEqual(RECORD);
        expect(commit).toHaveBeenCalledTimes(1);
    });

    it('sends nothing when the add cannot be signed into the record', async () => {
        (prepareAddDevice as jest.Mock).mockRejectedValueOnce(Object.assign(new Error('no keys'), { reason: 'new-phone-no-keys' }));
        await expect(sendToNewPhone({ slot: 'slot', key: 'k' }, 'Add a device')).rejects.toMatchObject({ reason: 'new-phone-no-keys' });
        expect(mockSealed).toEqual([]);
        expect(mockEvents.filter((e) => e.startsWith('idp /devices/pair/'))).toEqual([]);
    });

    it('keeps no add when the send failed', async () => {
        const commit = jest.fn(async () => undefined);
        (prepareAddDevice as jest.Mock).mockResolvedValue({ transfer: RECORD, commit });
        mockIdp.status = 404;
        await expect(sendToNewPhone({ slot: 'slot', key: 'k', holderKeys: KEYS })).rejects.toMatchObject({ reason: 'expired' });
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

    it('changes nothing when the removal needs the phrase, and goes ahead once the phrase signs it', async () => {
        const needsPhrase = Object.assign(new Error('needs the phrase'), { reason: 'needs-phrase' });
        (removeFromRecord as jest.Mock).mockRejectedValueOnce(needsPhrase);
        await expect(revokeDevice({ id: 'other', name: 'Other', createdAt: 2, secret: 'o' })).rejects.toMatchObject({ reason: 'needs-phrase' });
        (removeFromRecord as jest.Mock).mockRejectedValueOnce(needsPhrase);
        await expect(removeThisPhone('Remove this device')).rejects.toMatchObject({ reason: 'needs-phrase' });
        expect(mockEvents.filter((e) => e.startsWith('idp') || e === 'registry')).toEqual([]);

        await revokeDevice({ id: 'other', name: 'Other', createdAt: 2, secret: 'o' }, undefined, 'Remove device', 'the phrase');
        expect(mockEvents[0]).toBe(`remove ${OTHER_HOLDER_ID} (Remove device) with the phrase`);
        expect(mockEvents).toContain('idp /devices/revoke');
        mockEvents.length = 0;
        await removeThisPhone('Remove this device', 'the phrase');
        expect(mockEvents[0]).toBe(`remove ${'cd'.repeat(32)} (Remove this device) with the phrase`);
        expect(mockEvents).toContain('registry');
    });
});
