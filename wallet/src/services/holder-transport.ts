// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Where a holder's statements go once a phone has signed them, and where a
 * phone reads a holder's record from. Every send and every fetch of a record
 * goes through this module and nowhere else.
 *
 * - The holder's other phones get the record through the device registry
 *   (services/devices): it carries the record, every phone puts its own copy
 *   on it at each sync and takes the registry's by the record's rules.
 * - The vaults get it through privasys.id's holder record mailbox
 *   (/recovery/holder-record), kept per account: this phone leaves its whole
 *   record there after every change and at start-up, and the CLI reads it and
 *   puts it on the vaults before an operation. The CLI signs in as the
 *   identity the holder uses for the platform, which is not the wallet's main
 *   account, so the record is left under both. The statements are signed by the root or the phones and every
 *   vault checks them, so privasys.id can withhold one but not forge one.
 *
 * A holder approval also carries the record's tail after the head it names,
 * so a vault that is behind learns what it lacks from the approval itself.
 */

import { registrySession, syncRegistry } from '@/services/devices';
import { callWithPlatformToken } from '@/services/platform-token';
import type { SignedStatement } from '@/services/holder-record/statement';
import { resolveRecord } from '@/services/holder-record/conflicts';
import { loadHolderRecord, onTheWire } from '@/services/holder-store';

const IDP_BASE = process.env['EXPO_PUBLIC_IDP_URL'] || 'https://privasys.id';
const MAILBOX = `${IDP_BASE}/recovery/holder-record`;
/** The mailbox takes at most this many statements per write. */
const PER_PUT = 64;

/** Put the whole record in the mailbox with one credential, in parts. Resolves with the first refusal's status, or 0. */
async function putRecord(authorization: string, holderId: string, statements: SignedStatement[]): Promise<number> {
    for (let i = 0; i < statements.length; i += PER_PUT) {
        const res = await fetch(MAILBOX, {
            method: 'PUT',
            headers: { Authorization: authorization, 'Content-Type': 'application/json' },
            body: JSON.stringify({ holder_id: holderId, statements: statements.slice(i, i + PER_PUT) }),
        });
        if (!res.ok) return res.status;
    }
    return 0;
}

/**
 * Leave this phone's whole record in privasys.id's mailbox: under the main
 * account, and under the identity the holder uses for the platform, which is
 * the one the CLI reads it as. The mailbox keeps each text once, in the order
 * first sent, so sending all of it is harmless and makes up for a send that
 * failed before. In the background no token is minted for the second: a
 * phone without one sends it the next time it has one. Returns whether it all
 * went under the main account. Never throws.
 */
export async function mailHolderRecord(session: string | null = registrySession()): Promise<boolean> {
    if (!session) return false;
    const held = await loadHolderRecord();
    if (!held) return false;
    // Only what the record keeps: a statement it refuses (one a wallet wrote
    // under an older rule) would only be refused again by every vault.
    const statements = resolveRecord(held.holderId, held.statements).kept.map(onTheWire);
    if (statements.length === 0) return false;
    let mailed = false;
    try {
        const refused = await putRecord(`Bearer wallet:${session}`, held.holderId, statements);
        if (refused) console.warn(`[holder] the holder record mailbox refused the record (HTTP ${refused})`);
        mailed = refused === 0;
    } catch (e: any) {
        console.warn('[holder] the holder record mailbox was not reached:', e?.message ?? e);
    }
    try {
        let refused = 0;
        const called = await callWithPlatformToken(
            async (token) => {
                refused = await putRecord(`Bearer ${token}`, held.holderId, statements);
                // A refused token is dropped and the call is not repeated in the background.
                return new Response(null, { status: refused === 401 ? 401 : 204 });
            },
            { interactive: false },
        );
        if (called && refused) console.warn(`[holder] the mailbox refused the record for the platform identity (HTTP ${refused})`);
    } catch (e: any) {
        console.warn('[holder] the record was not left for the platform identity:', e?.message ?? e);
    }
    return mailed;
}

/**
 * Send a holder's new statements on: to the holder's other phones through the
 * registry, and to privasys.id's mailbox for the vaults (with `session`, or the
 * main account's session if one is open). `published` says whether the
 * registry was reached; the statements are kept on this phone either way, and
 * what did not go now goes at the next sync or start-up.
 */
export async function publishStatements(
    holderId: string,
    statements: SignedStatement[],
    session?: string
): Promise<{ published: boolean }> {
    console.log(`[holder] ${statements.length} statement(s) for holder ${holderId.slice(0, 12)}… go to the other phones and the mailbox`);
    const open = session ?? registrySession();
    if (!open) {
        console.log('[holder] no session is open; the statements go at the next sync');
        return { published: false };
    }
    let published = false;
    try {
        const reg = await syncRegistry(open);
        const sent = new Set(reg.holder?.holderId === holderId ? reg.holder.statements.map((s) => s.text) : []);
        published = statements.every((s) => sent.has(s.text));
    } catch (e: any) {
        console.warn('[holder] the registry was not reached; the statements go at the next sync:', e?.message ?? e);
    }
    await mailHolderRecord(open);
    return { published };
}

/**
 * A holder's record, every statement known, in receive order; null when none
 * is found. This phone's own copy, else the mailbox's (a phone just recovered
 * holds none yet).
 */
export async function fetchRecord(holderId: string, session: string | null = registrySession()): Promise<SignedStatement[] | null> {
    const local = await loadHolderRecord();
    if (local && local.holderId === holderId) return local.statements.map(onTheWire);
    if (!session) return null;
    try {
        const res = await fetch(`${MAILBOX}?holder_id=${encodeURIComponent(holderId)}`, {
            headers: { Authorization: `Bearer wallet:${session}` },
        });
        if (!res.ok) return null;
        const body = (await res.json()) as { holder_id?: string; statements?: unknown };
        if (body.holder_id !== holderId || !Array.isArray(body.statements)) return null;
        const statements = body.statements.filter(
            (s): s is SignedStatement => typeof (s as SignedStatement)?.text === 'string' && typeof (s as SignedStatement)?.signature === 'string'
        );
        return statements.length > 0 ? statements.map(onTheWire) : null;
    } catch (e: any) {
        console.warn('[holder] the holder record mailbox was not reached:', e?.message ?? e);
        return null;
    }
}
