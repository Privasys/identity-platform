// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

jest.mock('../services/fido2', () => ({ signBoundApproval: jest.fn(async () => ({ id: 'cred' })) }));
jest.mock('../services/devices', () => ({ myDeviceTag: jest.fn() }));
jest.mock('../stores/auth', () => ({ useAuthStore: { getState: () => ({}) } }));

import { signBoundApproval } from '../services/fido2';
import { approveVaultBatch, fetchVaultBatch } from '../services/vault-approval-api';
import { verifyVaultBatch } from '../services/vault-approval-batch';
import type { Credential } from '../stores/auth';
import { answer, promotes } from './fixtures/vault-batch';

const vector = answer(promotes());
const pending = () => answer(promotes());
const credential = { keyAlias: 'key', credentialId: 'cred', serverRpId: 'privasys.id' } as Credential;

const respond = (status: number, body: unknown) =>
    ({ ok: status < 400, status, json: async () => body, text: async () => JSON.stringify(body) }) as Response;
const fetchMock = jest.fn();

beforeEach(() => {
    fetchMock.mockReset();
    (signBoundApproval as jest.Mock).mockClear();
    global.fetch = fetchMock;
});

describe('fetchVaultBatch', () => {
    it('returns a list that verifies', async () => {
        fetchMock.mockResolvedValue(respond(200, pending()));
        const found = await fetchVaultBatch(vector.batch_id);
        expect(found.kind).toBe('ok');
        expect(String(fetchMock.mock.calls[0][0])).toContain(`/fido2/vault-approval/batch/pending?challenge=${vector.batch_id}`);
    });

    it('refuses a list that does not', async () => {
        fetchMock.mockResolvedValue(respond(200, { ...pending(), label: 'Something else' }));
        await expect(fetchVaultBatch(vector.batch_id)).resolves.toEqual({ kind: 'refused', reason: 'binding' });
    });

    it('refuses an answer that is not JSON', async () => {
        fetchMock.mockResolvedValue({ ok: true, status: 200, json: async () => { throw new SyntaxError('no'); } });
        await expect(fetchVaultBatch(vector.batch_id)).resolves.toEqual({ kind: 'refused', reason: 'malformed' });
    });

    it('says when the batch is no longer waiting', async () => {
        fetchMock.mockResolvedValue(respond(404, {}));
        await expect(fetchVaultBatch(vector.batch_id)).resolves.toEqual({ kind: 'gone' });
    });

    it('sends nothing for an id that cannot be a batch', async () => {
        await expect(fetchVaultBatch('../../admin')).resolves.toEqual({ kind: 'refused', reason: 'binding' });
        expect(fetchMock).not.toHaveBeenCalled();
    });
});

describe('approveVaultBatch', () => {
    const batch = () => verifyVaultBatch(vector.batch_id, pending());

    it('signs the recomputed binding and posts the assertion', async () => {
        fetchMock.mockResolvedValue(respond(200, { status: 'approved', count: vector.entries.length }));
        await approveVaultBatch(batch(), credential);
        const options = (signBoundApproval as jest.Mock).mock.calls[0][3];
        expect(options.challenge).toBe(vector.batch_id);
        const [url, init] = fetchMock.mock.calls[0];
        expect(String(url)).toContain(`/fido2/vault-approval/batch/complete?challenge=${vector.batch_id}`);
        expect(init.method).toBe('POST');
        expect(JSON.parse(init.body)).toEqual({ id: 'cred' });
    });

    it('fails when the identity provider refuses', async () => {
        fetchMock.mockResolvedValue(respond(400, { error: 'verification failed' }));
        await expect(approveVaultBatch(batch(), credential)).rejects.toThrow('400');
    });

    it('fails when the answer does not cover the whole list', async () => {
        fetchMock.mockResolvedValue(respond(200, { status: 'approved', count: 1 }));
        await expect(approveVaultBatch(batch(), credential)).rejects.toThrow('whole list');
    });
});
