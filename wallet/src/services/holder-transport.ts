// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Where a holder's statements go once a phone has signed them, and where a
 * phone reads a holder's record from. Every send and every fetch of a record
 * goes through this module and nowhere else.
 *
 * The holder's other phones get the record through the device registry
 * (services/devices): it carries the record, every phone puts its own copy on
 * it at each sync and takes the registry's by the record's rules. A statement
 * signed here is already in this phone's copy, so publishing it to the phones
 * is a sync; one that cannot run now runs at the next sync.
 *
 * Where records live for privasys.id and the vaults is not decided. Until it
 * is, nothing is sent there. A holder approval carries the record's tail
 * after the head it names in its proof, so a vault that is behind learns the
 * statements it lacks from the approval itself.
 *
 * `fetchRecord` answers this phone's own copy, or null.
 */

import { registrySession, syncRegistry } from '@/services/devices';
import type { SignedStatement } from '@/services/holder-record/statement';
import { loadHolderRecord, onTheWire } from '@/services/holder-store';

/**
 * Send a holder's new statements on: to the holder's other phones through the
 * registry (with `session`, or the main account's session if one is open),
 * and to the vaults, which take nothing yet. `published` says whether the
 * registry was reached; the statements are kept on this phone either way.
 */
export async function publishStatements(
    holderId: string,
    statements: SignedStatement[],
    session?: string
): Promise<{ published: boolean }> {
    console.log(
        `[holder] ${statements.length} statement(s) for holder ${holderId.slice(0, 12)}… go to the other phones; nowhere to send them to the vaults yet`
    );
    const open = session ?? registrySession();
    if (!open) {
        console.log('[holder] no session is open; the statements go to the other phones at the next sync');
        return { published: false };
    }
    try {
        const reg = await syncRegistry(open);
        const sent = new Set(reg.holder?.holderId === holderId ? reg.holder.statements.map((s) => s.text) : []);
        return { published: statements.every((s) => sent.has(s.text)) };
    } catch (e: any) {
        console.warn('[holder] the registry was not reached; the statements go at the next sync:', e?.message ?? e);
        return { published: false };
    }
}

/** A holder's record, every statement known, in receive order; null when none is found. This phone's copy for now. */
export async function fetchRecord(holderId: string): Promise<SignedStatement[] | null> {
    const local = await loadHolderRecord();
    return local && local.holderId === holderId ? local.statements.map(onTheWire) : null;
}
