// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * The pending vault approvals: what discovery lists is kept, not fetched again.
 */

const mockFetchOne = jest.fn();
const mockList = jest.fn();
jest.mock('@/services/vault-approval-api', () => ({
    declineVaultApproval: jest.fn(),
    declineVaultBatch: jest.fn(),
    fetchVaultApproval: (op: string) => mockFetchOne(op),
    fetchVaultBatch: jest.fn(),
    listVaultApprovals: (token: string) => mockList(token),
}));
const mockStorage = new Map<string, string>();
jest.mock('@/utils/storage', () => ({
    getItemAsync: jest.fn(async (k: string) => mockStorage.get(k) ?? null),
    setItemAsync: jest.fn(async (k: string, v: string) => void mockStorage.set(k, v)),
    deleteItemAsync: jest.fn(async (k: string) => void mockStorage.delete(k)),
}));
jest.mock('@/services/notification-dismiss', () => ({ requestAnswered: jest.fn() }));
jest.mock('@/services/privasys-id', () => ({
    getPrivasysAccount: () => ({ sessionToken: 'session', sessionExpiresAt: Date.now() + 60_000 }),
}));

import { KEEP_MS, useVaultApprovalsStore } from '@/stores/vaultApprovals';

const request = (op: string, expires = 100) =>
    ({ vault_op: op, options: { publicKey: { challenge: op } }, summary: { operation: 'promote', handle: 'h', measurement: '' }, expires_at: expires }) as never;

beforeEach(() => {
    useVaultApprovalsStore.getState().clearAll();
    mockFetchOne.mockReset();
    mockList.mockReset();
});

it('keeps what discovery listed and fetches only the ops it did not list', async () => {
    mockFetchOne.mockImplementation(async (op: string) => (op === 'from-push' ? request(op, 50) : null));
    useVaultApprovalsStore.setState({ knownOps: ['from-push'] });
    mockList.mockResolvedValue([request('listed', 200)]);

    await useVaultApprovalsStore.getState().discover();

    expect(mockFetchOne.mock.calls.map((c) => c[0])).toEqual(['from-push']);
    expect(useVaultApprovalsStore.getState().pending.map((r) => r.vault_op)).toEqual(['listed', 'from-push']);
});

it('still fetches every known op when discovery fails', async () => {
    mockFetchOne.mockImplementation(async (op: string) => request(op));
    useVaultApprovalsStore.setState({ knownOps: ['a'] });
    mockList.mockRejectedValue(new Error('down'));
    jest.spyOn(console, 'warn').mockImplementation(() => undefined);

    await useVaultApprovalsStore.getState().discover();

    expect(mockFetchOne).toHaveBeenCalledWith('a');
    expect(useVaultApprovalsStore.getState().pending.map((r) => r.vault_op)).toEqual(['a']);
});

describe('across a restart', () => {
    const flush = () => new Promise((r) => setImmediate(r));
    /** The wallet killed and started again: memory gone, storage kept. */
    async function restart() {
        await flush();
        const kept = new Map(mockStorage);
        useVaultApprovalsStore.setState({ knownOps: [], batchIds: [], declined: [], pending: [] });
        await flush();
        mockStorage.clear();
        for (const [k, v] of kept) mockStorage.set(k, v);
        await useVaultApprovalsStore.getState().hydrate();
        await flush();
    }

    beforeEach(async () => {
        mockStorage.clear();
        await useVaultApprovalsStore.getState().hydrate();
    });

    it('still shows a request opened from its notification, which is gone from the tray', async () => {
        mockFetchOne.mockImplementation(async (op: string) => request(op));
        useVaultApprovalsStore.getState().remember('tapped');
        await flush();
        await restart();
        expect(useVaultApprovalsStore.getState().knownOps).toEqual(['tapped']);
        expect(useVaultApprovalsStore.getState().pending.map((r) => r.vault_op)).toEqual(['tapped']);
    });

    it('drops a kept request the identity provider no longer holds', async () => {
        mockFetchOne.mockResolvedValueOnce(request('done')).mockResolvedValue(null);
        useVaultApprovalsStore.getState().remember('done');
        await flush();
        await restart();
        expect(useVaultApprovalsStore.getState().knownOps).toEqual([]);
    });

    it('does not bring back a declined request', async () => {
        mockFetchOne.mockImplementation(async (op: string) => request(op));
        useVaultApprovalsStore.getState().remember('no');
        await flush();
        useVaultApprovalsStore.getState().decline('no');
        await flush();
        await restart();
        useVaultApprovalsStore.getState().remember('no');
        expect(useVaultApprovalsStore.getState().knownOps).toEqual([]);
    });

    it('forgets what was kept longer ago than any request lives', async () => {
        mockFetchOne.mockImplementation(async (op: string) => request(op));
        const now = jest.spyOn(Date, 'now');
        now.mockReturnValue(1_000_000);
        useVaultApprovalsStore.getState().remember('old');
        await flush();
        now.mockReturnValue(1_000_000 + KEEP_MS);
        await restart();
        now.mockRestore();
        expect(useVaultApprovalsStore.getState().knownOps).toEqual([]);
    });

    it('keeps nothing after a wipe', async () => {
        mockFetchOne.mockImplementation(async (op: string) => request(op));
        useVaultApprovalsStore.getState().remember('x');
        await flush();
        useVaultApprovalsStore.getState().clearAll();
        await flush();
        await restart();
        expect(useVaultApprovalsStore.getState().knownOps).toEqual([]);
    });
});
