// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * The consent history prunes itself: 90 days, at most 100 entries, and never
 * an app's latest record, which the sign-in reads.
 */

const mockStore: Record<string, string> = {};
jest.mock('@/utils/storage', () => ({
    getItemAsync: jest.fn(async (key: string) => mockStore[key] ?? null),
    setItemAsync: jest.fn(async (key: string, value: string) => {
        mockStore[key] = value;
    }),
    deleteItemAsync: jest.fn(async (key: string) => {
        delete mockStore[key];
    }),
}));

import {
    HISTORY_MAX_AGE_SEC,
    HISTORY_MAX_ENTRIES,
    pruneHistory,
    useConsentStore,
    type ComputationReceipt,
    type ConsentRecord,
} from '@/stores/consent';

const NOW = 1_800_000_000;
const DAY = 24 * 60 * 60;

function record(id: string, rpId: string, ageDays: number): ConsentRecord {
    return {
        id,
        rpId,
        origin: 'privasys.id',
        requestedAttributes: ['name'],
        approvedAttributes: ['name'],
        deniedAttributes: [],
        decision: 'approved',
        persistent: true,
        teeType: 'none',
        enclaveMeasurement: '',
        codeHash: '',
        consentedAt: NOW - ageDays * DAY,
        expiresAt: 0,
    };
}

function receipt(id: string, ageDays: number): ComputationReceipt {
    return {
        receiptId: id,
        rpId: 'app',
        enclaveId: '',
        codeHash: '',
        inputHash: '',
        outputHash: '',
        timestamp: '',
        signature: '',
        receivedAt: NOW - ageDays * DAY,
    };
}

describe('pruning the history', () => {
    it('drops records and receipts older than 90 days', () => {
        const out = pruneHistory({
            records: [record('a1', 'a', 1), record('a2', 'a', 89), record('a3', 'a', 91)],
            receipts: [receipt('r1', 10), receipt('r2', 91)],
        }, NOW);
        expect(out.records.map((r) => r.id)).toEqual(['a1', 'a2']);
        expect(out.receipts.map((r) => r.receiptId)).toEqual(['r1']);
        expect(HISTORY_MAX_AGE_SEC).toBe(90 * DAY);
    });

    it('always keeps each app’s latest record, however old', () => {
        const out = pruneHistory({
            records: [record('a1', 'a', 1), record('b1', 'b', 400), record('b0', 'b', 500)],
            receipts: [],
        }, NOW);
        expect(out.records.map((r) => r.id)).toEqual(['a1', 'b1']);
    });

    it('keeps at most 100, dropping the oldest, and never an app’s latest', () => {
        // 150 recent records for one app, newest first, and an old latest for another.
        const many = Array.from({ length: 150 }, (_, i) => record(`a${i}`, 'a', i / 10));
        const out = pruneHistory({ records: [...many, record('old', 'b', 300)], receipts: [] }, NOW);
        expect(out.records).toHaveLength(HISTORY_MAX_ENTRIES);
        expect(out.records[0].id).toBe('a0');
        expect(out.records.map((r) => r.id)).toContain('old');
        expect(out.records.map((r) => r.id)).not.toContain('a149');
        const receipts = pruneHistory({ records: [], receipts: Array.from({ length: 130 }, (_, i) => receipt(`r${i}`, 1)) }, NOW);
        expect(receipts.receipts).toHaveLength(HISTORY_MAX_ENTRIES);
        expect(receipts.receipts[0].receiptId).toBe('r0');
    });

    it('prunes as each record is added, and keeps standing consents', () => {
        const s = useConsentStore.getState();
        s.clearAll();
        s.setStandingConsent({ rpId: 'a', attributes: ['name'], enclaveMeasurement: '', codeHash: '', grantedAt: 1 });
        const nowSec = Math.floor(Date.now() / 1000);
        for (let i = 0; i < 120; i++) {
            s.addRecord({ ...record(`x${i}`, 'a', 0), consentedAt: nowSec - (120 - i) });
        }
        const st = useConsentStore.getState();
        expect(st.records).toHaveLength(HISTORY_MAX_ENTRIES);
        expect(st.records[0].id).toBe('x119');
        expect(st.standingConsents).toHaveLength(1);
    });

    it('prunes a history grown before pruning existed when it loads, and writes it back', async () => {
        const nowSec = Math.floor(Date.now() / 1000);
        const old = Array.from({ length: 118 }, (_, i) => ({ ...record(`h${i}`, 'a', 0), consentedAt: nowSec - i }));
        mockStore['v1-consent'] = JSON.stringify({ records: old, standingConsents: [], receipts: [] });
        await useConsentStore.getState().hydrate();
        expect(useConsentStore.getState().records).toHaveLength(HISTORY_MAX_ENTRIES);
        await Promise.resolve();
        expect(JSON.parse(mockStore['v1-consent']).records).toHaveLength(HISTORY_MAX_ENTRIES);
    });
});
