// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Adding a device the other way round: the old device shows a code, the new
 * one scans it and posts its pairing link. The link counts as scanned only on
 * the invite this device opened, inside its "Add a device"; the new device
 * learns whether its post was taken, and anything but a 200 is an error.
 */

jest.mock('expo-crypto', () => ({
    getRandomBytes: (n: number) => new Uint8Array(require('crypto').randomBytes(n)),
}));
jest.mock('@/utils/storage', () => ({
    getItemAsync: jest.fn(async () => null),
    setItemAsync: jest.fn(async () => undefined),
    deleteItemAsync: jest.fn(async () => undefined),
}));
jest.mock('@/services/kyc', () => ({ loadKycRecords: async () => [], saveKycRecord: async () => undefined, scrubRetiredArtefacts: async () => undefined }));
jest.mock('@/services/website-passkeys', () => ({ syncedWebsitePasskeys: async () => [], importSyncedWebsitePasskeys: async () => 0 }));
jest.mock('expo-device', () => ({ modelName: 'Test Phone' }));
jest.mock('@/services/sovereign', () => ({
    ensureDataRoot: jest.fn(async () => new Uint8Array(32).fill(9)),
    peekDataRoot: jest.fn(async () => new Uint8Array(32).fill(9)),
}));
const mockCalls: { path: string; init: RequestInit }[] = [];
let mockAnswers: { status: number; body: unknown }[] = [];
jest.mock('@/services/idp-json', () => ({
    idpJson: jest.fn(async (path: string, init: RequestInit = {}) => {
        mockCalls.push({ path, init });
        return mockAnswers.shift() ?? { status: 500, body: null };
    }),
}));
let mockOpenSession: string | null = 'sess';
jest.mock('@/services/devices', () => ({
    ...jest.requireActual('@/services/devices'),
    registrySession: () => mockOpenSession,
}));
jest.mock('@/services/privasys-id', () => ({ ensurePrivasysSession: jest.fn(async () => ({ sessionToken: 'sess', userId: 'u' })) }));
jest.mock('@/services/device-flows', () => {
    class DeviceError extends Error {
        reason: string;
        constructor(r: string, m: string) {
            super(m);
            this.reason = r;
        }
    }
    return { DeviceError };
});

import { endAddDevice, inviteOpened, scannedPairing, startAddDevice } from '@/services/add-device-intent';
import { answerInvite, closeInvite, inviteLink, openInvite, parseInviteLink, waitForInvite } from '@/services/device-invite';

const ID = 'AbCdEfGhIjKlMnOpQrStUvWxYz012345';
const SLOT = 'SlotSlotSlotSlotSlotSlotSlotSlot';
const HASH = 'h'.repeat(43);
const V2 = `privasys-wallet://pair?v=2&s=${SLOT}&h=${HASH}`;

beforeEach(() => {
    endAddDevice();
    mockCalls.length = 0;
    mockAnswers = [];
});

describe('the invite code', () => {
    it('reads back only its own shape', () => {
        expect(parseInviteLink(inviteLink(ID))).toBe(ID);
        expect(parseInviteLink(` ${inviteLink(ID)}\n`)).toBe(ID);
        for (const bad of [
            V2,
            `privasys-wallet://pair-invite?i=short`,
            `privasys-wallet://pair-invite?i=${ID}&x=1`,
            `https://privasys.id/pair-invite?i=${ID}`,
            `privasys-wallet://pair-invite?i=${ID}/..`,
        ]) {
            expect(parseInviteLink(bad)).toBeNull();
        }
    });
});

describe('the old device', () => {
    it('opens no invite outside a started "Add a device"', async () => {
        mockAnswers = [{ status: 200, body: { invite: ID, read_token: 'tok', expires_in: 600 } }];
        await expect(openInvite()).rejects.toMatchObject({ reason: 'not-started' });
    });

    it('takes the new device’s link on its own invite, as if scanned', async () => {
        startAddDevice();
        mockAnswers = [{ status: 200, body: { invite: ID, read_token: 'tok', expires_in: 600 } }];
        const inv = await openInvite();
        expect(mockCalls[0].init.headers).toMatchObject({ Authorization: 'Bearer wallet:sess' });
        mockAnswers = [{ status: 200, body: { link: V2 } }];
        const link = await waitForInvite(inv, { aborted: false });
        expect(link).toMatchObject({ slot: SLOT, key: HASH, v: 2 });
        expect(scannedPairing()).toEqual(link);
        expect(mockCalls[1].init.headers).toMatchObject({ 'X-Pairing-Token': 'tok' });
    });

    it('drops a link that arrives on an invite it did not open', async () => {
        startAddDevice();
        inviteOpened('SomeOtherInviteSomeOtherInvite00');
        mockAnswers = [{ status: 200, body: { link: V2 } }];
        const link = await waitForInvite({ invite: ID, readToken: 'tok', expiresAt: Date.now() + 60_000 }, { aborted: false });
        expect(link).toBeNull();
        expect(scannedPairing()).toBeNull();
    });

    it('refuses anything but a version 2 pairing link', async () => {
        startAddDevice();
        inviteOpened(ID);
        mockAnswers = [{ status: 200, body: { link: `privasys-wallet://pair?s=${SLOT}&k=${HASH}` } }];
        await expect(waitForInvite({ invite: ID, readToken: 'tok', expiresAt: Date.now() + 60_000 }, { aborted: false })).rejects.toMatchObject({
            reason: 'not-ours',
        });
        expect(scannedPairing()).toBeNull();
    });

    it('says so when the invite has gone', async () => {
        startAddDevice();
        inviteOpened(ID);
        mockAnswers = [{ status: 404, body: null }];
        await expect(waitForInvite({ invite: ID, readToken: 'tok', expiresAt: Date.now() + 60_000 }, { aborted: false })).rejects.toMatchObject({
            reason: 'expired',
        });
    });

    it('closes its invite without asking for Face ID when no session is open', async () => {
        mockOpenSession = null;
        await closeInvite({ invite: ID, readToken: 'tok', expiresAt: 0 });
        expect(mockCalls).toHaveLength(0);
        mockOpenSession = 'sess';
    });

    it('closes its invite with its token', async () => {
        mockAnswers = [{ status: 204, body: null }];
        await closeInvite({ invite: ID, readToken: 'tok', expiresAt: 0 });
        expect(mockCalls[0].path).toBe(`/devices/invite/${ID}`);
        expect(mockCalls[0].init).toMatchObject({ method: 'DELETE', headers: { Authorization: 'Bearer wallet:sess', 'X-Pairing-Token': 'tok' } });
    });
});

describe('the new device', () => {
    it('posts its link, and resolves only on a 200', async () => {
        mockAnswers = [{ status: 200, body: { status: 'sent' } }];
        await expect(answerInvite(ID, V2)).resolves.toBeUndefined();
        expect(mockCalls[0].init).toMatchObject({ method: 'PUT', body: JSON.stringify({ link: V2 }) });
    });

    it.each([
        [409, 'used'],
        [404, 'expired'],
        [400, 'network'],
        [429, 'network'],
    ])('throws on a %i', async (status, reason) => {
        mockAnswers = [{ status, body: null }];
        await expect(answerInvite(ID, V2)).rejects.toMatchObject({ reason });
    });
});
