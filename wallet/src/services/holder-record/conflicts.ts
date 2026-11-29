// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Forks in a holder record, and which line wins.
 *
 * Two statements can name the same prev when two parties act at once. Every
 * holder of the statements resolves the same way, from the statements and
 * the order it received them in. At each fork, each branch is taken as its
 * own winning line (forks further down are resolved first), and the
 * branches are compared:
 *
 * 1. A line with a root-signed statement after the fork beats a line with
 *    none. Between root lines, the one whose first root statement has the
 *    earlier issued_at wins, then the lower hash of that statement's text.
 * 2. Otherwise, a remove_device of phone P on one line voids every statement
 *    P signed after the fork on any other line, and every statement signed
 *    by a phone a voided statement added. A line with a voided statement
 *    loses. If every line loses, none is set aside by this rule.
 * 3. Otherwise, the line whose first statement after the fork was received
 *    first stands.
 *
 * Two geneses for the same holder are a fork before the first statement,
 * and both are root statements, so rule 1 decides.
 *
 * A record keeps every valid statement it has received, in the order it
 * received them, so it can switch lines when a winning statement arrives
 * late. The head only ever moves to a line that extends or out-ranks the
 * current one.
 */

import { textHash } from './ids';
import { applyStatement, type RecordState } from './record';
import {
    type HolderStatement,
    HolderRecordError,
    parseStatement,
    type SignedStatement
} from './statement';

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
}

/** The first root-signed statement of a line, if any. */
function firstRoot(line: Step[]): Node | undefined {
    return line.find((s) => s.node.parsed.signer === 'root')?.node;
}

/** Whether a line loses its statements to removals on the other lines (rule 2). */
function voided(line: Step[], removedElsewhere: Set<string>): boolean {
    const voidedSigners = new Set(removedElsewhere);
    let lost = false;
    for (const { node } of line) {
        const s = node.parsed;
        if (s.signer === 'root' || !voidedSigners.has(s.signer)) continue;
        lost = true;
        if (s.kind === 'add_device') voidedSigners.add(s.device.deviceId);
    }
    return lost;
}

/** The winning line among the branches of one fork. */
function chooseLine<T extends Step[]>(branches: T[]): T | undefined {
    if (branches.length <= 1) return branches[0];

    // Rule 1: root lines win; the earliest first root statement, then the lowest hash.
    const rootLines = branches
        .map((line) => ({ line, root: firstRoot(line) }))
        .filter((x): x is { line: T; root: Node } => x.root !== undefined);
    if (rootLines.length > 0) {
        rootLines.sort((a, b) =>
            a.root.parsed.issuedAt !== b.root.parsed.issuedAt
                ? a.root.parsed.issuedAt - b.root.parsed.issuedAt
                : a.root.hash < b.root.hash
                  ? -1
                  : 1
        );
        return (rootLines[0] as { line: T }).line;
    }

    // Rule 2: removals on one line void the removed phone's statements on the others.
    const removedOn = branches.map(
        (line) =>
            new Set(
                line.flatMap(({ node }) =>
                    node.parsed.kind === 'remove_device' ? [node.parsed.deviceId] : []
                )
            )
    );
    const survivors = branches.filter((line, i) => {
        const elsewhere = new Set<string>();
        removedOn.forEach((set, j) => {
            if (j !== i) set.forEach((id) => elsewhere.add(id));
        });
        return !voided(line, elsewhere);
    });
    const pool = survivors.length > 0 ? survivors : branches;

    // Rule 3: the line received first.
    return pool.reduce((best, line) =>
        (line[0] as Step).node.index < (best[0] as Step).node.index ? line : best
    );
}

/**
 * Resolve a holder's statements, given in the order they were received, to
 * the winning line and its state. Statements for another holder, malformed
 * ones, ones that do not follow from their prev on its line, and ones whose
 * prev is not among them are refused. A repeated text counts once, at its
 * first arrival.
 */
export function resolveRecord(holderId: string, statements: SignedStatement[]): Resolution {
    const refused: Refusal[] = [];
    const nodes: Node[] = [];
    const seen = new Set<string>();
    statements.forEach((signed, index) => {
        let parsed: HolderStatement;
        try {
            parsed = parseStatement(signed.text);
        } catch (e) {
            refused.push(refusal(index, e));
            return;
        }
        if (parsed.holderId !== holderId) {
            refused.push({
                index,
                code: 'wrong-holder',
                message: 'holder record: the statement is for another holder'
            });
            return;
        }
        const hash = textHash(signed.text);
        if (seen.has(hash)) return;
        seen.add(hash);
        nodes.push({ signed, parsed, hash, index });
    });

    const children = new Map<string, Node[]>();
    for (const n of nodes) {
        const key = n.parsed.prev ?? '';
        const list = children.get(key) ?? [];
        list.push(n);
        children.set(key, list);
    }

    const placed = new Set<string>();
    const best = (state: RecordState | null, key: string): Step[] => {
        const branches: Step[][] = [];
        for (const node of children.get(key) ?? []) {
            let next: RecordState;
            try {
                next = applyStatement(state, node.signed, node.parsed);
            } catch (e) {
                refused.push(refusal(node.index, e));
                continue;
            }
            placed.add(node.hash);
            branches.push([{ node, state: next }, ...best(next, node.hash)]);
        }
        return chooseLine(branches) ?? [];
    };
    const line = best(null, '');

    for (const n of nodes) {
        if (!placed.has(n.hash) && !refused.some((r) => r.index === n.index)) {
            refused.push({
                index: n.index,
                code: 'unknown-prev',
                message: 'holder record: the statement does not follow any statement of the record'
            });
        }
    }
    refused.sort((a, b) => a.index - b.index);

    return {
        state: line.length > 0 ? (line[line.length - 1] as Step).state : null,
        line: line.map((s) => s.node.signed),
        lineHashes: line.map((s) => s.node.hash),
        kept: nodes.filter((n) => placed.has(n.hash)).map((n) => n.signed),
        refused
    };
}

function refusal(index: number, e: unknown): Refusal {
    if (e instanceof HolderRecordError) return { index, code: e.code, message: e.message };
    return { index, code: 'malformed', message: e instanceof Error ? e.message : String(e) };
}

/** What a holder keeps of a record: every valid statement in receive order, and the head it stands at. */
export interface HolderRecord {
    holderId: string;
    statements: SignedStatement[];
    head: string;
}

/**
 * What became of one statement put on a record:
 * - `extends`: it is on the winning line, which still runs through the old head;
 * - `outranks`: it is on a winning line that replaced the old head's;
 * - `kept`: valid, kept for later forks, but not on the winning line;
 * - `duplicate`: the record already had that text;
 * - `refused`: not part of the record, with `code` and `message`.
 */
export type PutOutcome = 'extends' | 'outranks' | 'kept' | 'duplicate' | 'refused';

export interface PutResult {
    record: HolderRecord;
    state: RecordState;
    /** One per incoming statement, in order. */
    results: { outcome: PutOutcome; code?: string; message?: string }[];
}

/**
 * Put statements on a record (or start one), and move the head only to a
 * line that extends or out-ranks the current one.
 */
export function putStatements(
    holderId: string,
    record: HolderRecord | null,
    incoming: SignedStatement[]
): PutResult {
    if (record !== null && record.holderId !== holderId) {
        throw new HolderRecordError('wrong-holder', 'the record is for another holder');
    }
    const before = record?.statements ?? [];
    const known = new Set(before.map((s) => textHash(s.text)));
    const r = resolveRecord(holderId, [...before, ...incoming]);
    if (r.state === null)
        throw new HolderRecordError(
            'no-genesis',
            'a record starts with a genesis signed by its root'
        );

    const onLine = new Set(r.lineHashes);
    const oldHeadOnLine = record === null || onLine.has(record.head);
    const results = incoming.map((s, i) => {
        const index = before.length + i;
        const refusedAs = r.refused.find((x) => x.index === index);
        if (refusedAs)
            return {
                outcome: 'refused' as const,
                code: refusedAs.code,
                message: refusedAs.message
            };
        const hash = textHash(s.text);
        if (known.has(hash)) return { outcome: 'duplicate' as const };
        known.add(hash);
        if (!onLine.has(hash)) return { outcome: 'kept' as const };
        return { outcome: oldHeadOnLine ? ('extends' as const) : ('outranks' as const) };
    });

    return {
        record: { holderId, statements: r.kept, head: r.state.head },
        state: r.state,
        results
    };
}

/**
 * Whether an approval naming `holderHead` and `deviceId` stands on a record:
 * the head is on the winning line, and the phone is enrolled in the latest
 * state. Throws a {@link HolderRecordError} saying why not; `unknown-head`
 * means the record must be sent first.
 */
export function checkApprovalHead(
    resolution: Resolution,
    holderHead: string,
    deviceId: string
): void {
    if (!resolution.state) throw new HolderRecordError('unknown-head', 'send the holder record');
    if (!resolution.lineHashes.includes(holderHead)) {
        const known = resolution.kept.some((s) => textHash(s.text) === holderHead);
        throw known
            ? new HolderRecordError('losing-line', 'the head is on a line that lost')
            : new HolderRecordError('unknown-head', 'send the holder record');
    }
    if (!resolution.state.devices.has(deviceId)) {
        throw new HolderRecordError(
            'not-enrolled',
            'the phone is not enrolled in the latest record'
        );
    }
}
