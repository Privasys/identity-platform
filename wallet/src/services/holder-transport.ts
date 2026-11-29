// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Where a holder's statements go once a phone has signed them, and where a
 * phone reads a holder's record from. Every send and every fetch of a record
 * goes through this module and nowhere else.
 *
 * Where records live, so that the holder's other phones, privasys.id and the
 * vaults all get them, is not decided. Until it is:
 *
 * - `publishStatements` sends nothing. It logs and answers
 *   `{published: false}`; the statements stay in this phone's copy.
 * - `fetchRecord` answers this phone's own copy, or null.
 *
 * What already works without it: a holder approval carries the record's tail
 * after the head it names in its proof, so a vault that is behind learns the
 * statements it lacks from the approval itself. A phone added from another
 * gets the record in the sealed transfer. What does not yet: a statement
 * signed on one phone reaching the holder's other phones, and a recovery on a
 * new phone finding the record.
 */

import type { SignedStatement } from '@/services/holder-record/statement';
import { loadHolderRecord } from '@/services/holder-store';

/** Send a holder's new statements to wherever records are kept. Sends nothing yet. */
export async function publishStatements(
    holderId: string,
    statements: SignedStatement[]
): Promise<{ published: boolean }> {
    console.log(
        `[holder] ${statements.length} statement(s) for holder ${holderId.slice(0, 12)}… kept on this phone; nowhere to publish them yet`
    );
    return { published: false };
}

/** A holder's record, every statement known, in receive order; null when none is found. This phone's copy for now. */
export async function fetchRecord(holderId: string): Promise<SignedStatement[] | null> {
    const local = await loadHolderRecord();
    return local && local.holderId === holderId ? local.statements : null;
}
