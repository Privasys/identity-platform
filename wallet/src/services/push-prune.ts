// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * This phone drops privasys.id's registrations of its push token for
 * identities it no longer holds.
 *
 * privasys.id keeps one registration per identity and phone, and never retired
 * one on its own: after a reinstall, a restore or an identity removed, it went
 * on sealing pushes to this phone for an identity the phone could not open
 * ("cannot be shown on this device"). The phone had no session for that
 * identity to unregister it with.
 *
 * So the phone asks, signed with its push binding key (services/push-bind),
 * for one opaque handle per registration on its token:
 *
 *     handle = hex( SHA-256( push_token ‖ 0x00 ‖ user_id ) )
 *
 * computes the same handle for each identity it holds, and drops the others.
 * It never says which identities it holds, and privasys.id never says whose
 * the other registrations are.
 *
 * It drops nothing unless at least one of its own handles is in the list: if
 * the wallet ever named its identities differently from privasys.id, every
 * handle would look foreign, and dropping them would silently stop this
 * phone's own sign-in requests.
 *
 * Runs once a day at start, and right away when the holder removes an
 * identity. A run that fails is tried again at the next start. A phone whose
 * token is not yet bound is refused, quietly, until a push binds it.
 */

import { sha256 } from '@/services/crypto';
import { useAuthStore } from '@/stores/auth';
import { bytesToHex } from '@/utils/encoding';
import * as SecureStore from '@/utils/storage';

import { mainAccountUserId } from './devices';
import { getPushToken } from './push-token';

const IDP_BASE = process.env['EXPO_PUBLIC_IDP_URL'] || 'https://privasys.id';
const LAST_RUN_KEY = 'push-prune-last';
const PENDING_KEY = 'push-prune-pending';
const DAY_MS = 24 * 60 * 60 * 1000;
const HANDLE = /^[0-9a-f]{64}$/;

export type PruneOutcome = 'dropped' | 'nothing' | 'skipped' | 'failed';

/** The handle privasys.id gives one identity's registration of a token. */
export function registrationHandle(pushToken: string, userId: string): string {
    return bytesToHex(sha256(new TextEncoder().encode(`${pushToken}\u0000${userId}`)));
}

/** The privasys.id user ids of every identity this phone holds: the main
 *  account and each identity at privasys.id, named as privasys.id names them. */
export function heldUserIds(): string[] {
    // Loaded when needed: identities brings expo-crypto, which the code that
    // answers a push in the background does not otherwise load.
    // eslint-disable-next-line @typescript-eslint/no-require-imports
    const { IDP_HOST, serverIdOf } = require('./identities') as typeof import('./identities');
    const auth = useAuthStore.getState();
    const ids = new Set<string>();
    if (auth.privasysId?.userId) ids.add(mainAccountUserId(auth.privasysId.userId));
    for (const c of auth.credentials) {
        if (c.origin !== IDP_HOST || !c.userHandle) continue;
        ids.add(serverIdOf(c));
    }
    return [...ids];
}

/**
 * The handles to drop: those on the token that are not this phone's, sorted
 * ascending without repeats. Null when none of this phone's own handles is
 * listed, which means drop nothing.
 */
export function handlesToDrop(listed: string[], pushToken: string, held: string[]): string[] | null {
    const own = new Set(held.map((id) => registrationHandle(pushToken, id)));
    if (!listed.some((h) => own.has(h))) return null;
    return [...new Set(listed.filter((h) => !own.has(h)))].sort();
}

let running: Promise<PruneOutcome> | null = null;

/** Flows that are adding identities to this phone (a restore, an account
 *  move): while one runs, an identity can be registered at privasys.id before
 *  it is in the store, so no run drops anything. */
let addingIdentities = 0;

/**
 * Run `flow` with pruning held off: a run that starts, or reaches its drop,
 * while it is in progress is skipped and is not owed.
 */
export async function whileAddingIdentities<T>(flow: () => Promise<T>): Promise<T> {
    addingIdentities++;
    try {
        return await flow();
    } finally {
        addingIdentities--;
    }
}

/**
 * Drop this token's registrations of identities the phone does not hold. Once
 * a day unless `now` is set or a run is still owed.
 */
export function pruneOwnRegistrations(now = false): Promise<PruneOutcome> {
    if (!running) running = run(now).finally(() => (running = null));
    return running;
}

/**
 * After the holder removes an identity: owe a run, then try it at once. Never
 * waited on: the removal does not depend on privasys.id answering.
 */
export function pruneAfterRemoval(): void {
    void (async () => {
        await SecureStore.setItemAsync(PENDING_KEY, '1').catch(() => undefined);
        await pruneOwnRegistrations(true);
    })().catch((e) => console.warn('[push-prune] after removal', e));
}

async function run(now: boolean): Promise<PruneOutcome> {
    const pushToken = getPushToken();
    if (!pushToken || addingIdentities > 0) return 'skipped';
    const pending = (await SecureStore.getItemAsync(PENDING_KEY).catch(() => null)) === '1';
    if (!now && !pending) {
        const last = Number((await SecureStore.getItemAsync(LAST_RUN_KEY).catch(() => null)) ?? 0);
        if (Date.now() - last < DAY_MS) return 'skipped';
    }
    // Nothing held: nothing to ask about.
    if (heldUserIds().length === 0) return 'skipped';

    const outcome = await reconcile(pushToken).catch((e) => {
        console.warn('[push-prune] failed', e);
        return 'failed' as const;
    });
    // An identity was being added meanwhile: try again at the next start,
    // with nothing written.
    if (outcome === 'busy') return 'skipped';
    if (outcome === 'failed') {
        // Owed again at the next start.
        await SecureStore.setItemAsync(PENDING_KEY, '1').catch(() => undefined);
        return outcome;
    }
    // Not bound yet ('skipped'): asked again tomorrow, and a run still owed
    // stays owed.
    if (outcome !== 'skipped') await SecureStore.deleteItemAsync(PENDING_KEY).catch(() => undefined);
    await SecureStore.setItemAsync(LAST_RUN_KEY, String(Date.now())).catch(() => undefined);
    return outcome;
}

async function reconcile(pushToken: string): Promise<PruneOutcome | 'busy'> {
    // Loaded when a run happens: push-bind listens for the push token as soon
    // as it is loaded, which the flows importing this module need not do.
    // eslint-disable-next-line @typescript-eslint/no-require-imports
    const { registrationsDropProof, registrationsListProof } = require('./push-bind') as typeof import('./push-bind');
    const listRes = await fetch(`${IDP_BASE}/push-token/registrations`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ push_token: pushToken, ...(await registrationsListProof(pushToken)) }),
    });
    // Not bound yet: the next push the holder sees carries the challenge.
    if (listRes.status === 403) return 'skipped';
    if (!listRes.ok) return 'failed';
    const body = (await listRes.json().catch(() => null)) as { handles?: unknown } | null;
    const listed = Array.isArray(body?.handles) ? body.handles.filter((h): h is string => typeof h === 'string' && HANDLE.test(h)) : null;
    if (!listed) return 'failed';

    // What the phone holds now, after the listing: an identity signed in to
    // while the listing was on its way is in the store before it is
    // registered (sign-in-finish), so it is counted as held, never dropped.
    if (addingIdentities > 0) return 'busy';
    const held = heldUserIds();
    if (held.length === 0) return 'skipped';
    const drop = handlesToDrop(listed, pushToken, held);
    if (drop === null) {
        console.warn('[push-prune] none of this phone’s identities is registered on its token: dropping nothing');
        return 'nothing';
    }
    if (drop.length === 0) return 'nothing';

    const dropRes = await fetch(`${IDP_BASE}/push-token/drop`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ push_token: pushToken, handles: drop, ...(await registrationsDropProof(pushToken, drop)) }),
    });
    if (!dropRes.ok) return 'failed';
    console.log(`[push-prune] dropped ${drop.length} registration(s) of identities this phone no longer holds`);
    return 'dropped';
}

/**
 * Forget when the last run was and whether one is owed. Part of the wallet
 * wipe: the next identity on this phone runs at its first start.
 */
export async function clearPushPruneLocalState(): Promise<void> {
    await Promise.all([SecureStore.deleteItemAsync(LAST_RUN_KEY), SecureStore.deleteItemAsync(PENDING_KEY)]);
}
