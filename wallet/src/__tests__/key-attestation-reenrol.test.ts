// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * An iPhone holder key's attestation when privasys.id has no App Attest key
 * on record for this wallet: one fresh wallet attestation, then the same
 * request again. Any other refusal is not retried.
 */

jest.mock('../../modules/app-attest/src/index', () => ({
    getState: jest.fn(async () => ({ supported: true, keyId: 'k1' })),
    generateAssertion: jest.fn(async () => 'assertion'),
}));
jest.mock('@/stores/auth', () => ({
    useAuthStore: { getState: () => ({ privasysId: { sessionToken: 'tok', sessionExpiresAt: Date.now() + 60_000 } }) },
}));
jest.mock('../services/privasys-id', () => ({ ensurePrivasysSession: jest.fn() }));
jest.mock('../services/wia', () => ({ clearWia: jest.fn(async () => undefined), ensureWia: jest.fn(async () => 'new.wia.jwt') }));

import { iosKeyAttestation } from '../services/key-attestation';
import { clearWia, ensureWia } from '../services/wia';

const answer = (status: number, body: unknown) => ({
    ok: status >= 200 && status < 300,
    status,
    json: async () => body,
    text: async () => JSON.stringify(body),
});
const fetchMock = jest.fn();
(global as any).fetch = fetchMock;

beforeEach(() => {
    fetchMock.mockReset();
    (clearWia as jest.Mock).mockClear();
    (ensureWia as jest.Mock).mockClear();
});

describe('Key attestation with no recorded App Attest key', () => {
    it('enrols once, then asks again and returns the statement', async () => {
        fetchMock
            .mockResolvedValueOnce(answer(403, { error: 'no strict-checked App Attest key on record for this wallet' }))
            .mockResolvedValueOnce(answer(200, { statement: 'a.b.c' }));
        await expect(iosKeyAttestation('h'.repeat(43), 'cn')).resolves.toBe('a.b.c');
        expect(clearWia).toHaveBeenCalledTimes(1);
        expect(ensureWia).toHaveBeenCalledTimes(1);
        expect(fetchMock).toHaveBeenCalledTimes(2);
    });

    it('enrols again for a key that is too old', async () => {
        fetchMock
            .mockResolvedValueOnce(answer(403, { error: 'the App Attest key is too old; enrol again' }))
            .mockResolvedValueOnce(answer(200, { statement: 'a.b.c' }));
        await expect(iosKeyAttestation('h'.repeat(43), 'cn')).resolves.toBe('a.b.c');
    });

    it('stops after one new enrolment', async () => {
        fetchMock.mockResolvedValue(answer(403, { error: 'no strict-checked App Attest key on record for this wallet' }));
        await expect(iosKeyAttestation('h'.repeat(43), 'cn')).rejects.toThrow('403');
        expect(ensureWia).toHaveBeenCalledTimes(1);
        expect(fetchMock).toHaveBeenCalledTimes(2);
    });

    it('does not ask again when enrolment gives no wallet attestation', async () => {
        (ensureWia as jest.Mock).mockResolvedValueOnce(null);
        fetchMock.mockResolvedValue(answer(403, { error: 'no strict-checked App Attest key on record for this wallet' }));
        await expect(iosKeyAttestation('h'.repeat(43), 'cn')).rejects.toThrow('could not enrol again');
        expect(fetchMock).toHaveBeenCalledTimes(1);
    });

    it('does not enrol for any other refusal', async () => {
        fetchMock.mockResolvedValue(answer(403, { error: 'assertion counter did not advance' }));
        await expect(iosKeyAttestation('h'.repeat(43), 'cn')).rejects.toThrow('403');
        fetchMock.mockResolvedValue(answer(503, { error: 'key attestation is not available' }));
        await expect(iosKeyAttestation('h'.repeat(43), 'cn')).rejects.toThrow('503');
        expect(ensureWia).not.toHaveBeenCalled();
    });
});
