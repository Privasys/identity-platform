// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * An ID check's details proved by the attribute verifier (kind "ivr"): the
 * receipt's fields as the identity verifier returned them, never its presence
 * commitment, under the ID check's own holder key and salt, and nothing asked
 * before the verifier's cut-off.
 */

jest.mock('expo-crypto', () => ({ getRandomBytes: jest.fn((n: number) => new Uint8Array(n)) }));
const mockStore = new Map<string, string>();
jest.mock('@/utils/storage', () => ({
    getItemAsync: jest.fn(async (k: string) => mockStore.get(k) ?? null),
    setItemAsync: jest.fn(async (k: string, v: string) => void mockStore.set(k, v)),
    deleteItemAsync: jest.fn(async (k: string) => void mockStore.delete(k)),
}));
jest.mock('@/services/wia', () => ({
    ensureWia: jest.fn(async () => null),
    lastWiaError: () => null,
    verifierDevicePublicKey: jest.fn(async () => 'DEVICE'),
    signForVerifier: jest.fn(async () => 'AA'),
}));
jest.mock('@/services/encauth', () => ({ derToRawEcdsa: jest.fn() }));
jest.mock('@/services/app-attest', () => ({ getAttestationServerToken: jest.fn(async () => '') }));
jest.mock('@/services/attestation', () => ({ attestEnclave: jest.fn(), inspectAttestation: jest.fn() }));
jest.mock('../../modules/native-ratls/src/index', () => ({ post: jest.fn(), request: jest.fn() }));
jest.mock('../../modules/native-keys/src/index', () => ({
    getPublicKey: jest.fn(async () => ({ publicKey: 'DEVICE' })),
}));
const mockAttest = jest.fn(async () => []);
const mockPastCutOff = jest.fn();
jest.mock('@/services/attribute-verifier', () => {
    const actual = jest.requireActual('@/services/attribute-verifier');
    return { ...actual, attest: (...a: unknown[]) => (mockAttest as any)(...a), verifierPastCutOff: () => mockPastCutOff() };
});

import { clearKycRecords, credentialsFromIdCheck, ivrAttestMaterial, saveKycRecord, type KycRecord } from '@/services/kyc';
import { useProfileStore } from '@/stores/profile';

const S = (c: string) => c.repeat(22);
const RECORD: KycRecord = {
    jti: 'ivr-1',
    ivr: 'h.p.s',
    fields: { given_name: 'ADA', family_name: 'LOVELACE', birthdate: '1815-12-10', nationality: 'GBR', picture_dg2: 'x', unknown: 'y' },
    salts: { given_name: S('A'), family_name: S('B'), birthdate: S('C'), picture_dg2: S('D'), unknown: S('E') },
    measurement: 'm',
    verifiedAt: 1,
    holderSalt: S('H'),
    boundHolderPub: 'DEVICE',
};

beforeEach(async () => {
    mockStore.clear();
    mockAttest.mockClear();
    mockPastCutOff.mockReset();
    useProfileStore.setState({ profile: { pairwiseSeed: '11'.repeat(32), attributes: [] } as any });
    await clearKycRecords();
});

describe('the material', () => {
    it('sends the fields the verifier proves that have a salt, value as stored, and never the presence commitment', () => {
        const m = ivrAttestMaterial(RECORD);
        expect(m.ivr).toBe('h.p.s');
        expect(m.fields).toEqual({
            given_name: { value: 'ADA', salt: S('A') },
            family_name: { value: 'LOVELACE', salt: S('B') },
            birthdate: { value: '1815-12-10', salt: S('C') },
        });
        expect(m.include_picture).toBe(false);
    });

    it('never sends the picture unless asked, and then only when committed and within the verifier’s bound', () => {
        const withPicture = { ...RECORD, fields: { ...RECORD.fields, picture_id: 'p'.repeat(10) }, salts: { ...RECORD.salts, picture_id: S('P') } };
        expect(ivrAttestMaterial(withPicture).include_picture).toBe(false);
        expect(ivrAttestMaterial(withPicture).fields.picture_id).toBeUndefined();
        const m = ivrAttestMaterial(withPicture, { includePicture: true });
        expect(m.include_picture).toBe(true);
        expect(m.fields.picture_id).toEqual({ value: 'p'.repeat(10), salt: S('P') });
        const big = { ...withPicture, fields: { ...withPicture.fields, picture_id: 'p'.repeat((100 << 10) + 1) } };
        expect(ivrAttestMaterial(big, { includePicture: true }).include_picture).toBe(false);
        expect(ivrAttestMaterial(big, { includePicture: true }).fields.picture_id).toBeUndefined();
        expect(ivrAttestMaterial(RECORD, { includePicture: true }).include_picture).toBe(false);
    });
});

describe('credentialsFromIdCheck', () => {
    it('asks nothing without an ID check', async () => {
        expect(await credentialsFromIdCheck()).toBe(false);
        expect(mockPastCutOff).not.toHaveBeenCalled();
    });

    it('asks nothing before the verifier’s cut-off, or when it cannot tell', async () => {
        await saveKycRecord(RECORD);
        for (const answer of [false, null]) {
            mockPastCutOff.mockResolvedValue(answer);
            expect(await credentialsFromIdCheck()).toBe(false);
        }
        expect(mockAttest).not.toHaveBeenCalled();
    });

    it('sends nothing for a receipt without its holder salt', async () => {
        await saveKycRecord({ ...RECORD, holderSalt: undefined });
        mockPastCutOff.mockResolvedValue(true);
        expect(await credentialsFromIdCheck()).toBe(false);
        expect(mockAttest).not.toHaveBeenCalled();
    });

    it('never sends the portrait by default, as after a new ID check, even when one was committed', async () => {
        await saveKycRecord({ ...RECORD, fields: { ...RECORD.fields, picture_id: 'p'.repeat(10) }, salts: { ...RECORD.salts, picture_id: S('P') } });
        mockPastCutOff.mockResolvedValue(true);
        expect(await credentialsFromIdCheck()).toBe(true);
        const material = (mockAttest.mock.calls[0] as unknown[])[1] as { fields: Record<string, unknown>; include_picture: boolean };
        expect(material.include_picture).toBe(false);
        expect(material.fields.picture_id).toBeUndefined();
    });

    it('after the cut-off, sends kind "ivr" with the ID check’s holder key and salt, in one call', async () => {
        await saveKycRecord(RECORD);
        mockPastCutOff.mockResolvedValue(true);
        expect(await credentialsFromIdCheck()).toBe(true);
        expect(mockAttest).toHaveBeenCalledTimes(1);
        expect(mockAttest).toHaveBeenCalledWith('ivr', ivrAttestMaterial(RECORD), S('H'), { holder: 'identity' });
    });
});
