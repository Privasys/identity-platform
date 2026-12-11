// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Consent store — tracks data sharing decisions and history.
 *
 * Records which apps requested what data, when the user consented/denied,
 * and what attestation state the enclave had at the time.
 */

import * as SecureStore from '@/utils/storage';
import { create } from 'zustand';

/** A single data sharing consent record. */
/**
 * One attribute as it was actually disclosed.
 *
 * The keys alone were never enough to answer "what did this app get". A holder
 * who has since changed their display name or their email cannot learn the
 * answer by reading their profile, because the profile holds what is true now
 * and this record is about what left the device then.
 */
export interface DisclosedAttribute {
    key: string;
    /**
     * The value as sent. Absent when what went was a proof, and absent on
     * records written before this was captured, which the UI must show as not
     * recorded rather than as nothing sent.
     */
    value?: string;
    /**
     * The enclave computed this from the identity receipt, so the wallet never
     * held a value and none was sent. Distinct from simply having no value: one
     * says a proof went, the other says we do not know what did.
     */
    proofOnly?: boolean;
}

export interface ConsentRecord {
    /** Unique ID for this consent event. */
    id: string;
    /** RP ID of the requesting enclave app. */
    rpId: string;
    /** Origin of the enclave. */
    origin: string;
    /** Display name of the app (if known). */
    appName?: string;
    /** Attributes that were requested. */
    requestedAttributes: string[];
    /** Attributes the user approved sharing. */
    approvedAttributes: string[];
    /**
     * What was actually sent for each approved attribute, captured at the
     * moment of disclosure. Optional because records written before 1.5.0 do
     * not have it; `approvedAttributes` remains the authoritative list of what
     * was approved.
     */
    disclosed?: DisclosedAttribute[];
    /** Attributes the user denied. */
    deniedAttributes: string[];
    /** User decision: 'approved' | 'denied' | 'partial' (some approved, some denied). */
    decision: 'approved' | 'denied' | 'partial';
    /** Whether the user checked "always share with this app". */
    persistent: boolean;
    /** TEE type at the time of consent. */
    teeType: 'sgx' | 'tdx' | 'sev-snp' | 'nvidia-gpu' | 'none';
    /** MRENCLAVE / MRTD at the time of consent. */
    enclaveMeasurement: string;
    /** Code hash at the time of consent. */
    codeHash: string;
    /** Epoch seconds when consent was given. */
    consentedAt: number;
    /** Epoch seconds when this consent expires (0 = per-request). */
    expiresAt: number;
}

/** Standing consent — "always share X with app Y". */
export interface StandingConsent {
    /** RP ID of the app. */
    rpId: string;
    /** Attributes to auto-share. */
    attributes: string[];
    /** The enclave measurement when standing consent was granted. */
    enclaveMeasurement: string;
    /** Code hash when standing consent was granted. */
    codeHash: string;
    /** Epoch seconds when granted. */
    grantedAt: number;
}

/** Computation receipt from an enclave. */
export interface ComputationReceipt {
    /** Receipt ID. */
    receiptId: string;
    /** RP ID of the enclave app. */
    rpId: string;
    /** Enclave identity (mrenclave or mrtd). */
    enclaveId: string;
    /** Hash of the code that processed the data. */
    codeHash: string;
    /** Hash of the input data. */
    inputHash: string;
    /** Hash of the output/result. */
    outputHash: string;
    /** ISO 8601 timestamp. */
    timestamp: string;
    /** Signature from the enclave's RA-TLS key. */
    signature: string;
    /** Epoch seconds when received. */
    receivedAt: number;
}

export interface ConsentState {
    /** All consent records (history). */
    records: ConsentRecord[];
    /** Standing consents for auto-sharing. */
    standingConsents: StandingConsent[];
    /** Computation receipts. */
    receipts: ComputationReceipt[];

    /** Record a new consent decision. */
    addRecord: (record: ConsentRecord) => void;
    /** Delete one consent-history record by id. */
    removeRecord: (id: string) => void;
    /** Clear the consent history (keeps standing consents + receipts). */
    clearRecords: () => void;
    /** Get consent history for a specific app. */
    getRecordsForApp: (rpId: string) => ConsentRecord[];
    /** Set a standing consent. */
    setStandingConsent: (consent: StandingConsent) => void;
    /** Remove a standing consent. */
    removeStandingConsent: (rpId: string) => void;
    /** Get standing consent for an app (if exists and enclave measurement matches). */
    getStandingConsent: (rpId: string, enclaveMeasurement: string, codeHash: string) => StandingConsent | undefined;
    /** Add a computation receipt. */
    addReceipt: (receipt: ComputationReceipt) => void;
    /** Get receipts for a specific app. */
    getReceiptsForApp: (rpId: string) => ComputationReceipt[];
    /** Clear all consent data. */
    clearAll: () => void;
    /** Hydrate from secure storage. */
    hydrate: () => Promise<void>;
}


/** How long a consent record or receipt stays in the history, in seconds: 90 days. */
export const HISTORY_MAX_AGE_SEC = 90 * 24 * 60 * 60;
/** The most records the history keeps, and separately the most receipts. */
export const HISTORY_MAX_ENTRIES = 100;

/**
 * The history, pruned: entries older than 90 days go, then the oldest beyond
 * 100. Each record also holds a copy of what was shared, which should not be
 * kept for ever, and the whole history is one stored item rewritten on every
 * change.
 *
 * Each app's LATEST record is always kept, whatever its age: the sign-in
 * reads it (the newest record for the app, the first in the list) to know
 * what the holder decided and whether "Always share" stands. Standing
 * consents are kept apart and never pruned here.
 */
export function pruneHistory<T extends { records: ConsentRecord[]; receipts: ComputationReceipt[] }>(
    h: T,
    nowSec: number = Math.floor(Date.now() / 1000),
): Pick<T, 'records' | 'receipts'> {
    const cutoff = nowSec - HISTORY_MAX_AGE_SEC;
    const seen = new Set<string>();
    const latest = new Set<ConsentRecord>();
    for (const r of h.records) {
        if (!seen.has(r.rpId)) {
            seen.add(r.rpId);
            latest.add(r);
        }
    }
    // Newest first, as stored. Older entries beyond the cap go first; an
    // app's latest record never counts against what is dropped.
    let room = Math.max(0, HISTORY_MAX_ENTRIES - latest.size);
    const records = h.records.filter((r) => {
        if (latest.has(r)) return true;
        if (r.consentedAt < cutoff || room === 0) return false;
        room--;
        return true;
    });
    const receipts = h.receipts.filter((r) => r.receivedAt >= cutoff).slice(0, HISTORY_MAX_ENTRIES);
    return { records, receipts };
}
const STORE_KEY = 'v1-consent';

export const useConsentStore = create<ConsentState>((set, get) => ({
    records: [],
    standingConsents: [],
    receipts: [],

    addRecord: (record) => {
        set((s) => pruneHistory({ records: [record, ...s.records], receipts: s.receipts }));
        persist(get());
    },

    removeRecord: (id) => {
        set((s) => ({ records: s.records.filter((r) => r.id !== id) }));
        persist(get());
    },

    clearRecords: () => {
        set({ records: [] });
        persist(get());
    },

    getRecordsForApp: (rpId) => {
        return get().records.filter((r) => r.rpId === rpId);
    },

    setStandingConsent: (consent) => {
        set((s) => {
            const existing = s.standingConsents.findIndex((c) => c.rpId === consent.rpId);
            if (existing >= 0) {
                const updated = [...s.standingConsents];
                updated[existing] = consent;
                return { standingConsents: updated };
            }
            return { standingConsents: [...s.standingConsents, consent] };
        });
        persist(get());
    },

    removeStandingConsent: (rpId) => {
        set((s) => ({
            standingConsents: s.standingConsents.filter((c) => c.rpId !== rpId)
        }));
        persist(get());
    },

    getStandingConsent: (rpId, enclaveMeasurement, codeHash) => {
        return get().standingConsents.find(
            (c) =>
                c.rpId === rpId &&
                c.enclaveMeasurement === enclaveMeasurement &&
                c.codeHash === codeHash
        );
    },

    addReceipt: (receipt) => {
        set((s) => pruneHistory({ records: s.records, receipts: [receipt, ...s.receipts] }));
        persist(get());
    },

    getReceiptsForApp: (rpId) => {
        return get().receipts.filter((r) => r.rpId === rpId);
    },

    clearAll: () => {
        set({ records: [], standingConsents: [], receipts: [] });
        SecureStore.deleteItemAsync(STORE_KEY).catch(console.error);
    },

    hydrate: async () => {
        const raw = await SecureStore.getItemAsync(STORE_KEY);
        if (!raw) return;
        try {
            const data = JSON.parse(raw);
            const records: ConsentRecord[] = data.records ?? [];
            const receipts: ComputationReceipt[] = data.receipts ?? [];
            // Pruned as it loads, so a history grown before pruning existed
            // shrinks at the first start, and is written back only then.
            const pruned = pruneHistory({ records, receipts });
            set({ ...pruned, standingConsents: data.standingConsents ?? [] });
            if (pruned.records.length !== records.length || pruned.receipts.length !== receipts.length) {
                persist(get());
            }
        } catch {
            // Corrupted data — start fresh
        }
    }
}));

function persist(state: ConsentState) {
    const data = {
        records: state.records,
        standingConsents: state.standingConsents,
        receipts: state.receipts
    };
    SecureStore.setItemAsync(STORE_KEY, JSON.stringify(data)).catch(console.error);
}
