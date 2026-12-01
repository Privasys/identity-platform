// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * This phone's copy of its holder record, and its own approval and receive
 * keys as the record pins them.
 *
 * Kept: the holder_id, every valid statement in the order this phone received
 * it (each `{text, signature}`), and this phone's device entry (its device_id,
 * both public keys in hex, and the aliases of the two hardware keys). The
 * resolved state is computed from the statements whenever it is needed, so it
 * can never disagree with them. The recovery phrase and the root key derived
 * from it are never stored, here or anywhere.
 *
 * Each statement has its own storage entry, so no single value grows with the
 * record. The count is written last: a write cut short leaves the record as
 * it was, since statements are only ever appended.
 *
 * No native calls: the hardware keys are made and used in services/holder,
 * and deleted by the wipe, which reads their aliases here first.
 */

// The record's own modules, not its index: the index also brings the phrase
// derivation, which this store never needs.
import { checkApprovalHead, putStatements, type ReceivedStatement, resolveRecord, type Resolution } from '@/services/holder-record/conflicts';
import type { RecordState } from '@/services/holder-record/record';
import { HolderRecordError, type SignedStatement } from '@/services/holder-record/statement';
import * as SecureStore from '@/utils/storage';

const HOLDER_ID_KEY = 'privasys.holder.id';
const HOLDER_COUNT_KEY = 'privasys.holder.count';
const HOLDER_STATEMENT_KEY = 'privasys.holder.statement.';
const HOLDER_DEVICE_KEY = 'privasys.holder.device';
const HOLDER_ALIASES_KEY = 'privasys.holder.aliases';

/** The most statements a record keeps, as a vault does. */
export const MAX_STATEMENTS = 512;

const HEX64 = /^[0-9a-f]{64}$/;

/** The aliases of this phone's approval and receive keys in its secure hardware. */
export interface HolderKeyAliases {
    approval: string;
    receive: string;
}

/** This phone as a holder record pins it. Keys are SEC1 uncompressed P-256, lowercase hex. */
export interface HolderDevice {
    deviceId: string;
    approvalKey: string;
    receiveKey: string;
    aliases: HolderKeyAliases;
}

/**
 * This phone's copy of a holder record: every statement kept, in receive
 * order, each with when this phone received it (Unix seconds; absent for one
 * kept before that was recorded), which the record's rules weigh as a vault
 * does (holder-record/conflicts).
 */
export interface StoredRecord {
    holderId: string;
    statements: ReceivedStatement[];
}

async function readJson<T>(key: string): Promise<T | null> {
    try {
        const raw = await SecureStore.getItemAsync(key);
        return raw ? (JSON.parse(raw) as T) : null;
    } catch {
        return null;
    }
}

// ---------------------------------------------------------------- this phone's keys

export async function loadHolderAliases(): Promise<HolderKeyAliases | null> {
    const a = await readJson<HolderKeyAliases>(HOLDER_ALIASES_KEY);
    return a && typeof a.approval === 'string' && typeof a.receive === 'string' ? a : null;
}

/** Kept before the keys are made, so the wipe finds a key even if making the other failed. */
export async function saveHolderAliases(aliases: HolderKeyAliases): Promise<void> {
    await SecureStore.setItemAsync(HOLDER_ALIASES_KEY, JSON.stringify(aliases));
}

export async function loadHolderDevice(): Promise<HolderDevice | null> {
    const d = await readJson<HolderDevice>(HOLDER_DEVICE_KEY);
    return d && HEX64.test(d.deviceId) && d.aliases ? d : null;
}

export async function saveHolderDevice(device: HolderDevice): Promise<void> {
    await SecureStore.setItemAsync(HOLDER_DEVICE_KEY, JSON.stringify(device));
}

// ---------------------------------------------------------------- the record

/** This phone's holder_id, or null when it holds no record. */
export async function holderIdOnPhone(): Promise<string | null> {
    const id = await SecureStore.getItemAsync(HOLDER_ID_KEY).catch(() => null);
    return id && HEX64.test(id) ? id : null;
}

/** This phone's copy of its record, or null when it holds none. */
export async function loadHolderRecord(): Promise<StoredRecord | null> {
    const holderId = await holderIdOnPhone();
    if (!holderId) return null;
    const count = Number(await SecureStore.getItemAsync(HOLDER_COUNT_KEY).catch(() => null));
    if (!Number.isSafeInteger(count) || count < 1 || count > MAX_STATEMENTS) return null;
    const statements: ReceivedStatement[] = [];
    for (let i = 0; i < count; i++) {
        const s = await readJson<ReceivedStatement>(HOLDER_STATEMENT_KEY + i);
        if (!s || typeof s.text !== 'string' || typeof s.signature !== 'string') return null;
        const receivedAt = typeof s.receivedAt === 'number' && Number.isSafeInteger(s.receivedAt) ? s.receivedAt : undefined;
        statements.push({ text: s.text, signature: s.signature, ...(receivedAt !== undefined ? { receivedAt } : {}) });
    }
    return { holderId, statements };
}

/** A statement as it leaves this phone: its text and signature, never when this phone received it. */
export function onTheWire(s: SignedStatement): SignedStatement {
    return { text: s.text, signature: s.signature };
}

/** Replace this phone's record. */
async function saveHolderRecord(record: StoredRecord, previousCount: number): Promise<void> {
    if (record.statements.length > MAX_STATEMENTS) {
        throw new HolderRecordError('too-long', 'the record has more statements than a vault keeps');
    }
    for (const [i, s] of record.statements.entries()) {
        await SecureStore.setItemAsync(
            HOLDER_STATEMENT_KEY + i,
            JSON.stringify({ text: s.text, signature: s.signature, ...(s.receivedAt !== undefined ? { receivedAt: s.receivedAt } : {}) })
        );
    }
    await SecureStore.setItemAsync(HOLDER_ID_KEY, record.holderId);
    await SecureStore.setItemAsync(HOLDER_COUNT_KEY, String(record.statements.length));
    for (let i = record.statements.length; i < previousCount; i++) {
        await SecureStore.deleteItemAsync(HOLDER_STATEMENT_KEY + i);
    }
}

/**
 * Put statements on this phone's record, or start it. Every statement must
 * be valid (it may sit on a line that does not win); one that is refused
 * refuses the whole put and nothing is stored. A record of another holder is
 * replaced only when `replace` is set (a phrase recovery).
 *
 * With `skipRefused` (the record another phone sent, through the registry),
 * a refused statement is left out and the rest are kept, as a vault keeps
 * what it takes of a record sent to it: one statement this phone's rules
 * refuse never holds back the others.
 */
export async function addStatements(
    holderId: string,
    incoming: SignedStatement[],
    replace = false,
    skipRefused = false
): Promise<{ record: StoredRecord; state: RecordState }> {
    const held = await loadHolderRecord();
    if (held && held.holderId !== holderId && !replace) {
        throw new HolderRecordError('wrong-holder', 'this phone holds the record of another holder');
    }
    const base = held && held.holderId === holderId ? { holderId, statements: held.statements, head: '' } : null;
    if (base) base.head = resolveRecord(holderId, base.statements).state?.head ?? '';
    const put = putStatements(holderId, base, incoming);
    const refused = put.results.find((r) => r.outcome === 'refused');
    if (refused && skipRefused) console.warn('[holder] statements from another phone left out:', refused.message);
    else if (refused) throw new HolderRecordError(refused.code ?? 'refused', refused.message ?? 'a statement was refused');
    const record = { holderId, statements: put.record.statements };
    await saveHolderRecord(record, held?.statements.length ?? 0);
    return { record, state: put.state };
}

/** The winning line and state of this phone's record, or null when it holds none. */
export async function localResolution(): Promise<{ holderId: string; resolution: Resolution } | null> {
    const held = await loadHolderRecord();
    if (!held) return null;
    return { holderId: held.holderId, resolution: resolveRecord(held.holderId, held.statements) };
}

/**
 * Whether this phone may approve as `holderId` at `holderHead`: it holds that
 * holder's record, the head is on its winning line, and this phone is
 * enrolled in the latest state. Returns this phone's keys and the statements
 * after the head on that line, for the proof to carry. Throws a
 * {@link HolderRecordError} saying why not.
 */
export async function holderApprovalFor(
    holderId: string,
    holderHead: string
): Promise<{ device: HolderDevice; tail: SignedStatement[] }> {
    const local = await localResolution();
    if (!local || local.holderId !== holderId) {
        throw new HolderRecordError('other-holder', 'the approval is for a holder this phone is not');
    }
    const device = await loadHolderDevice();
    if (!device) throw new HolderRecordError('not-enrolled', 'this phone has no approval key');
    checkApprovalHead(local.resolution, holderHead, device.deviceId);
    const at = local.resolution.lineHashes.indexOf(holderHead);
    return { device, tail: local.resolution.line.slice(at + 1).map(onTheWire) };
}

/** {@link holderApprovalFor} as a yes or no, for the card's check. */
export async function holderApprovalStands(holderId: string, holderHead: string): Promise<boolean> {
    try {
        await holderApprovalFor(holderId, holderHead);
        return true;
    } catch {
        return false;
    }
}

/** Part of Clear All Data. The wipe deletes the hardware keys, whose aliases it read first. */
export async function clearHolderLocalState(): Promise<void> {
    const count = Number(await SecureStore.getItemAsync(HOLDER_COUNT_KEY).catch(() => null));
    const n = Number.isSafeInteger(count) && count > 0 ? Math.min(count, MAX_STATEMENTS) : 0;
    for (let i = 0; i < n; i++) await SecureStore.deleteItemAsync(HOLDER_STATEMENT_KEY + i);
    for (const k of [HOLDER_COUNT_KEY, HOLDER_ID_KEY, HOLDER_DEVICE_KEY, HOLDER_ALIASES_KEY]) {
        await SecureStore.deleteItemAsync(k);
    }
}
