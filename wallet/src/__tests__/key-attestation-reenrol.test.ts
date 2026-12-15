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
jest.mock('@/stores/auth', () => {
    const state: any = {
        privasysId: { sessionToken: 'tok', sessionExpiresAt: Date.now() + 10 * 24 * 3600_000 },
        setPrivasysId: (v: unknown) => {
            state.privasysId = v;
        },
    };
    return { mockAuthState: state, useAuthStore: { getState: () => state } };
});
jest.mock('../services/privasys-id', () => ({ ensurePrivasysSession: jest.fn(async () => ({ sessionToken: 'fresh', userId: 'u' })) }));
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

// Each test an hour after the last, past any pause a test left.
let clock = Date.now() + 60 * 60 * 1000;
let nowSpy: jest.SpyInstance;
beforeEach(() => {
    clock += 60 * 60 * 1000;
    nowSpy = jest.spyOn(Date, 'now').mockImplementation(() => clock);
    fetchMock.mockReset();
    (clearWia as jest.Mock).mockClear();
    (ensureWia as jest.Mock).mockClear();
});

afterEach(() => nowSpy.mockRestore());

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

    it('does not enrol again within ten minutes, across calls, and does after', async () => {
        const noKey = answer(403, { error: 'no strict-checked App Attest key on record for this wallet' });
        fetchMock.mockResolvedValue(noKey);
        await expect(iosKeyAttestation('h'.repeat(43), 'cn')).rejects.toThrow('403');
        expect(ensureWia).toHaveBeenCalledTimes(1);
        clock += 9 * 60 * 1000;
        await expect(iosKeyAttestation('h'.repeat(43), 'cn')).rejects.toThrow('only minutes ago');
        expect(ensureWia).toHaveBeenCalledTimes(1);
        clock += 2 * 60 * 1000;
        fetchMock.mockReset();
        fetchMock.mockResolvedValueOnce(noKey).mockResolvedValueOnce(answer(200, { statement: 'a.b.c' }));
        await expect(iosKeyAttestation('h'.repeat(43), 'cn')).resolves.toBe('a.b.c');
        expect(ensureWia).toHaveBeenCalledTimes(2);
    });
});

describe('A session privasys.id has forgotten', () => {
    const { ensurePrivasysSession } = jest.requireMock('../services/privasys-id') as { ensurePrivasysSession: jest.Mock };
    const { mockAuthState } = jest.requireMock('@/stores/auth') as { mockAuthState: any };
    const bearer = (call: number) => (fetchMock.mock.calls[call][1] as { headers: Record<string, string> }).headers.Authorization;

    beforeEach(() => {
        ensurePrivasysSession.mockClear();
        mockAuthState.privasysId = { sessionToken: 'tok', sessionExpiresAt: clock + 60_000 };
    });

    it('signs in again once on a 401 and asks with the new session', async () => {
        fetchMock.mockResolvedValueOnce(answer(401, { error: 'a wallet session is required' })).mockResolvedValueOnce(answer(200, { statement: 'a.b.c' }));
        await expect(iosKeyAttestation('h'.repeat(43), 'cn')).resolves.toBe('a.b.c');
        expect(bearer(0)).toBe('Bearer wallet:tok');
        expect(bearer(1)).toBe('Bearer wallet:fresh');
        expect(ensurePrivasysSession).toHaveBeenCalledTimes(1);
    });

    it('does not sign in again twice', async () => {
        fetchMock.mockResolvedValue(answer(401, { error: 'a wallet session is required' }));
        await expect(iosKeyAttestation('h'.repeat(43), 'cn')).rejects.toThrow('401');
        expect(fetchMock).toHaveBeenCalledTimes(2);
    });
});

describe("privasys.id's reason for a 403", () => {
    it('goes into the error, for the log', async () => {
        fetchMock.mockResolvedValue(answer(403, { error: 'assertion counter did not advance' }));
        await expect(iosKeyAttestation('h'.repeat(43), 'cn')).rejects.toThrow('key attestation refused (403): assertion counter did not advance');
    });

    it('is left out when it is not one of its plain sentences', async () => {
        fetchMock.mockResolvedValue(answer(403, { error: 'x'.repeat(200) }));
        await expect(iosKeyAttestation('h'.repeat(43), 'cn')).rejects.toThrow(/^key attestation refused \(403\)$/);
        fetchMock.mockResolvedValue(answer(403, { error: 'eyJhbGciOi.<script>' }));
        await expect(iosKeyAttestation('h'.repeat(43), 'cn')).rejects.toThrow(/^key attestation refused \(403\)$/);
    });
});
