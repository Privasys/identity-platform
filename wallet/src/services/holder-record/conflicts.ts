// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Forks in a holder record, which line wins, and which statements a record
 * takes: the vault's own rules (wire formats §7.1 and §13, enclave-os-holder),
 * so this phone's head is the head a vault holds. The vault's published
 * vectors replay here (holder-vault-vectors.test.ts).
 *
 * Which line wins depends only on the statements and the order they were
 * received. Two statements can name the same prev when two parties act at
 * once. Below each statement, its children are taken in the order received,
 * each as its own best line (forks further down resolved first), and a later
 * one replaces the line kept so far only when it beats it:
 *
 * 1. A line with a root-signed statement beats a line with none. Between two
 *    root lines, the one whose first root statement has the earlier issued_at
 *    wins, then the lower hash of that statement's text.
 * 2. Otherwise, a remove_device on one line voids what the removed phone
 *    signed on the other, and what phones it (transitively) added signed. A
 *    removal counts only if it is not itself voided, so a thief's phone cannot
 *    void the owner's removal of it by removing the owner back. Removals are
 *    taken in order of their distance from the fork; two at the same distance
 *    are weighed together. The line that loses statements this way, when the
 *    other does not, loses.
 * 3. Otherwise, the line received first stands.
 *
 * Which statements a record takes (putStatements) also depends on when each
 * arrived (security review 2026-11-30). A phone-signed statement is refused
 * when the phone is not enrolled in the record's current state (a removal that
 * reached a record is final there), when it branches from a statement received
 * more than FORK_WINDOW_SECS ago, or when the phone or the record is over its
 * quota. Root statements are never refused for these reasons. A record has one
 * genesis.
 */

import { textHash } from './ids';
import { applyStatement, type RecordState } from './record';
import {
    type HolderStatement,
    HolderRecordError,
    parseStatement,
    type SignedStatement,
    verifyDeviceSignature
} from './statement';

/** A phone may branch only from a statement received this recently (seconds). */
export const FORK_WINDOW_SECS = 24 * 3600;
/** The statements one phone may sign in a record, of any kind. */
export const MAX_DEVICE_STATEMENTS = 16;
/** The phone-signed statements that are not removals a record takes. */
export const MAX_PHONE_ADDITIONS = 512;
/**
 * How far a vault lets a new root statement's issued_at be from the time it
 * receives it (enclave-os-holder ROOT_SKEW_SECS): rule 1 orders root lines by
 * that date. Checked here only with `strictRootDates`: a phone takes its
 * other phones' root statements late by design (through the registry, when
 * it next syncs), and refusing them would set it apart from its own holder.
 */
export const ROOT_SKEW_SECS = 600;

/** How a record takes statements: as a vault holding the record does, or as a phone. */
export interface TakeOptions {
    /** Refuse a root statement dated more than ROOT_SKEW_SECS from `now`, as a vault does. */
    strictRootDates?: boolean;
}

/** A statement as a record keeps it: with when it was received (Unix seconds; 0 or absent when not known). */
export interface ReceivedStatement extends SignedStatement {
    receivedAt?: number;
}

interface Node {
    signed: SignedStatement;
    parsed: HolderStatement;
    hash: string;
    /** Its position in the receive order. */
    index: number;
}

interface Step {
    node: Node;
    state: RecordState;
}

export interface Refusal {
    /** The statement's position in the input. */
    index: number;
    code: string;
    message: string;
}

export interface Resolution {
    /** The state at the head of the winning line; null when no valid genesis was given. */
    state: RecordState | null;
    /** The winning line, genesis first. */
    line: SignedStatement[];
    /** The hash of each statement on the winning line, in order. */
    lineHashes: string[];
    /** Every valid statement, winning or not, in receive order, without duplicates. */
    kept: SignedStatement[];
    /** The statements that are not part of the record, with why. Duplicates are not listed. */
    refused: Refusal[];
    /** The state after each valid statement, by its hash. */
    states: Map<string, RecordState>;
}

/** Whether line `a` beats line `b`, both after the same fork; `b` was received first. */
function beats(a: Step[], b: Step[]): boolean {
    // Rule 1.
    const firstRoot = (l: Step[]) => l.find((s) => s.node.parsed.signer === 'root')?.node;
    const ra = firstRoot(a);
    const rb = firstRoot(b);
    if (ra && !rb) return true;
    if (!ra && rb) return false;
    if (ra && rb) {
        if (ra.parsed.issuedAt !== rb.parsed.issuedAt) return ra.parsed.issuedAt < rb.parsed.issuedAt;
        return ra.hash < rb.hash;
    }
    // Rule 2.
    const voided = (l: Step[], removed: Set<string>): boolean[] => {
        const tainted = new Set(removed);
        return l.map(({ node }) => {
            const s = node.parsed;
            if (s.signer === 'root') return false;
            const v = tainted.has(s.signer);
            if (v && s.kind === 'add_device') tainted.add(s.device.deviceId);
            return v;
        });
    };
    const removal = (l: Step[], d: number): string | undefined => {
        const s = l[d]?.node.parsed;
        return s?.kind === 'remove_device' ? s.deviceId : undefined;
    };
    const byA = new Set<string>();
    const byB = new Set<string>();
    for (let d = 0; d < Math.max(a.length, b.length); d++) {
        const va = voided(a, byB);
        const vb = voided(b, byA);
        const newA = va[d] ? undefined : removal(a, d);
        const newB = vb[d] ? undefined : removal(b, d);
        if (newA) byA.add(newA);
        if (newB) byB.add(newB);
    }
    const aLoses = voided(a, byB).includes(true);
    const bLoses = voided(b, byA).includes(true);
    // Rule 3.
    return bLoses && !aLoses;
}

/**
 * Resolve a holder's statements, given in the order they were received, to
 * the winning line and its state. Statements for another holder, malformed
 * ones, a second genesis, ones that do not follow from their prev on its line,
 * and ones whose prev is not among them are refused. A repeated text counts
 * once, at its first arrival.
 */
export function resolveRecord(holderId: string, statements: SignedStatement[]): Resolution {
    const refused: Refusal[] = [];
    const nodes: Node[] = [];
    const seen = new Set<string>();
    let genesis: Node | undefined;
    statements.forEach((signed, index) => {
        let parsed: HolderStatement;
        try {
            parsed = parseStatement(signed.text);
        } catch (e) {
            refused.push(refusal(index, e));
            return;
        }
        if (parsed.holderId !== holderId) {
            refused.push({ index, code: 'wrong-holder', message: 'holder record: the statement names another holder' });
            return;
        }
        const hash = textHash(signed.text);
        if (seen.has(hash)) return;
        seen.add(hash);
        const node = { signed, parsed, hash, index };
        if (parsed.prev === null) {
            if (genesis) {
                refused.push({ index, code: 'has-genesis', message: 'holder record: the record already has its genesis' });
                return;
            }
            genesis = node;
        }
        nodes.push(node);
    });

    const children = new Map<string, Node[]>();
    for (const n of nodes) {
        if (n.parsed.prev === null) continue;
        const list = children.get(n.parsed.prev) ?? [];
        list.push(n);
        children.set(n.parsed.prev, list);
    }

    const states = new Map<string, RecordState>();
    const placed = new Set<string>();
    // The best line below a statement: its children in the order received,
    // each a candidate kept only when it beats the line kept so far.
    const bestBelow = (state: RecordState, hash: string): Step[] => {
        let best: Step[] | undefined;
        for (const node of children.get(hash) ?? []) {
            let next: RecordState;
            try {
                next = applyStatement(state, node.signed, node.parsed);
            } catch (e) {
                refused.push(refusal(node.index, e));
                continue;
            }
            placed.add(node.hash);
            states.set(node.hash, next);
            const cand = [{ node, state: next }, ...bestBelow(next, node.hash)];
            if (!best || beats(cand, best)) best = cand;
        }
        return best ?? [];
    };

    let line: Step[] = [];
    if (genesis) {
        try {
            const first = applyStatement(null, genesis.signed, genesis.parsed);
            placed.add(genesis.hash);
            states.set(genesis.hash, first);
            line = [{ node: genesis, state: first }, ...bestBelow(first, genesis.hash)];
        } catch (e) {
            refused.push(refusal(genesis.index, e));
        }
    }

    for (const n of nodes) {
        if (!placed.has(n.hash) && !refused.some((r) => r.index === n.index)) {
            refused.push({
                index: n.index,
                code: 'unknown-prev',
                message: 'holder record: unknown prev: send the statements before it'
            });
        }
    }
    refused.sort((a, b) => a.index - b.index);

    return {
        state: line.length > 0 ? (line[line.length - 1] as Step).state : null,
        line: line.map((s) => s.node.signed),
        lineHashes: line.map((s) => s.node.hash),
        kept: nodes.filter((n) => placed.has(n.hash)).map((n) => n.signed),
        refused,
        states
    };
}

function refusal(index: number, e: unknown): Refusal {
    if (e instanceof HolderRecordError) return { index, code: e.code, message: e.message };
    return { index, code: 'malformed', message: e instanceof Error ? e.message : String(e) };
}

/** What a holder keeps of a record: every statement taken, in receive order, and the head it stands at. */
export interface HolderRecord {
    holderId: string;
    statements: ReceivedStatement[];
    head: string;
}

/**
 * What became of one statement put on a record:
 * - `extends`: it is on the winning line, which still runs through the old head;
 * - `outranks`: it is on a winning line that replaced the old head's;
 * - `kept`: taken, kept for later forks, but not on the winning line;
 * - `duplicate`: the record already had that text;
 * - `refused`: not taken, with `code` and `message`.
 */
export type PutOutcome = 'extends' | 'outranks' | 'kept' | 'duplicate' | 'refused';

export interface PutResult {
    record: HolderRecord;
    state: RecordState;
    /** One per incoming statement, in order. */
    results: { outcome: PutOutcome; code?: string; message?: string }[];
}

const nowSecs = () => Math.floor(Date.now() / 1000);

/**
 * Whether a record holding `taken` (in receive order) takes `s`, received at
 * `now`: the vault's HolderRecord::apply. Throws a HolderRecordError saying
 * why not. Returns false for a statement the record already has.
 */
function take(holderId: string, taken: ReceivedStatement[], s: SignedStatement, now: number, opts: TakeOptions): boolean {
    const parsed = parseStatement(s.text);
    if (parsed.holderId !== holderId) throw new HolderRecordError('wrong-holder', 'holder record: the statement names another holder');
    const hash = textHash(s.text);
    if (taken.some((t) => textHash(t.text) === hash)) return false;
    if (parsed.prev === null) {
        if (taken.length > 0) throw new HolderRecordError('has-genesis', 'holder record: the record already has its genesis');
        applyStatement(null, s, parsed);
        return true;
    }
    if (taken.length === 0) throw new HolderRecordError('no-genesis', 'holder record: send the genesis first');
    const r = resolveRecord(holderId, taken);
    const at = r.states.get(parsed.prev);
    if (!at) throw new HolderRecordError('unknown-prev', 'holder record: unknown prev: send the statements before it');
    applyStatement(at, s, parsed);
    if (parsed.signer === 'root') {
        if (opts.strictRootDates && Math.abs(parsed.issuedAt - now) > ROOT_SKEW_SECS) {
            throw new HolderRecordError(
                'root-date',
                `holder record: a root statement must be dated within ${ROOT_SKEW_SECS} s of this vault's time`
            );
        }
        return true;
    }

    const signer = parsed.signer;
    const current = r.state as RecordState;
    // Final here: a phone the current record does not enrol signs nothing more, on any line.
    if (!current.devices.has(signer)) {
        throw new HolderRecordError(
            'removed-here',
            "holder record: the signing phone is not enrolled in the holder's current record (a removal that reached this vault is final here)"
        );
    }
    // A branch starts only from recent history.
    if (parsed.prev !== current.head) {
        const received = taken.find((t) => textHash(t.text) === parsed.prev)?.receivedAt ?? 0;
        if (received + FORK_WINDOW_SECS < now) {
            throw new HolderRecordError(
                'old-branch',
                'holder record: a phone may only branch from a statement this vault received in the last day: build on the current head'
            );
        }
    }
    // Quotas: per phone, of any kind; per record, additions only.
    const signers = taken.map((t) => parseStatement(t.text));
    if (signers.filter((t) => t.signer === signer).length >= MAX_DEVICE_STATEMENTS) {
        throw new HolderRecordError('phone-quota', 'holder record: this phone has signed as many statements as it may');
    }
    if (parsed.kind !== 'remove_device') {
        const additions = signers.filter((t) => t.signer !== 'root' && t.kind !== 'remove_device').length;
        if (additions >= MAX_PHONE_ADDITIONS) throw new HolderRecordError('record-full', 'holder record: too many statements for one holder');
    }
    return true;
}

/**
 * Put statements, received at `now` (Unix seconds), on a record (or start
 * one), in order, by the vault's rules, and move the head only to a line that
 * extends or out-ranks the current one.
 */
export function putStatements(
    holderId: string,
    record: HolderRecord | null,
    incoming: SignedStatement[],
    now: number = nowSecs(),
    opts: TakeOptions = {}
): PutResult {
    if (record !== null && record.holderId !== holderId) {
        throw new HolderRecordError('wrong-holder', 'the record is for another holder');
    }
    const taken: ReceivedStatement[] = [...(record?.statements ?? [])];
    const outcomes: ({ outcome: 'refused'; code: string; message: string } | { outcome: 'duplicate' } | { outcome: 'taken'; hash: string })[] = [];
    for (const s of incoming) {
        try {
            if (take(holderId, taken, s, now, opts)) {
                taken.push({ text: s.text, signature: s.signature, receivedAt: now });
                outcomes.push({ outcome: 'taken', hash: textHash(s.text) });
            } else {
                outcomes.push({ outcome: 'duplicate' });
            }
        } catch (e) {
            const r = refusal(0, e);
            outcomes.push({ outcome: 'refused', code: r.code, message: r.message });
        }
    }
    const r = resolveRecord(holderId, taken);
    if (r.state === null) throw new HolderRecordError('no-genesis', 'a record starts with a genesis signed by its root');

    const onLine = new Set(r.lineHashes);
    const oldHeadOnLine = record === null || onLine.has(record.head);
    const results = outcomes.map((o) => {
        if (o.outcome !== 'taken') return o;
        if (!onLine.has(o.hash)) return { outcome: 'kept' as const };
        return { outcome: oldHeadOnLine ? ('extends' as const) : ('outranks' as const) };
    });
    return { record: { holderId, statements: taken, head: r.state.head }, state: r.state, results };
}

/**
 * Whether an approval naming `holderHead` and `deviceId` stands on a record:
 * the head is on the winning line, and the phone is enrolled in the latest
 * state. Throws a {@link HolderRecordError} saying why not; `unknown-head`
 * means the record must be sent first.
 */
export function checkApprovalHead(resolution: Resolution, holderHead: string, deviceId: string): void {
    if (!resolution.state) {
        throw new HolderRecordError('unknown-head', 'holder approval: the vault holds no record for this holder: send the holder record');
    }
    if (!resolution.lineHashes.includes(holderHead)) {
        const known = resolution.kept.some((s) => textHash(s.text) === holderHead);
        throw known
            ? new HolderRecordError('losing-line', 'holder approval: holder_head is on a losing line')
            : new HolderRecordError('unknown-head', 'holder approval: unknown holder_head: send the holder record');
    }
    if (!resolution.state.devices.has(deviceId)) {
        throw new HolderRecordError('not-enrolled', "holder approval: the phone is not enrolled in the holder's latest record");
    }
}

/**
 * A phone approval as a vault checks it (§13.4, steps 2 and 4): the head
 * stands (checkApprovalHead), and `signature` is that phone's signature over
 * `text`.
 */
export function verifyHolderApproval(
    resolution: Resolution,
    deviceId: string,
    holderHead: string,
    text: string,
    signature: string
): void {
    checkApprovalHead(resolution, holderHead, deviceId);
    const d = resolution.state!.devices.get(deviceId)!;
    if (!verifyDeviceSignature(text, signature, d.approvalKey)) {
        throw new HolderRecordError('bad-signature', 'holder approval: the phone signature does not verify');
    }
}
