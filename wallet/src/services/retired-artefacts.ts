// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Proofs and ID receipts a verifier no longer accepts (F5), kept so that no
 * other copy brings them back.
 *
 * When a verifier answers "reverify", the wallet drops the old artefact
 * (services/attribute-proofs, services/kyc). The holder's other phones and the
 * profile backup may still hold a copy, and device sync or a restore would put
 * it back: the attribute would then show as verified again, which it is not,
 * until its next use. So the dropped artefacts are remembered here, a record
 * that names one of them is never saved again, and every import ends by
 * removing what it brought back.
 */

import * as SecureStore from '@/utils/storage';
import { base64urlToBytes } from '@/utils/encoding';

const KEY = 'privasys.retired-artefacts';
/** Each list keeps its newest entries: an old artefact stops arriving once
 *  every copy has been dropped. */
const MAX = 200;

interface Retired {
    /** ID check records, by jti. */
    ivrJtis: string[];
    /** ID receipts, as sent. */
    ivrs: string[];
    /** Attribute proofs, by jti. */
    proofJtis: string[];
}

const empty = (): Retired => ({ ivrJtis: [], ivrs: [], proofJtis: [] });

export async function loadRetired(): Promise<Retired> {
    try {
        const raw = await SecureStore.getItemAsync(KEY);
        if (!raw) return empty();
        const p = JSON.parse(raw) as Partial<Retired>;
        const list = (v: unknown) => (Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string') : []);
        return { ivrJtis: list(p.ivrJtis), ivrs: list(p.ivrs), proofJtis: list(p.proofJtis) };
    } catch {
        return empty();
    }
}

/** Writes one after another: two retirements at once (two disclosures in one
 *  sign-in) would otherwise each read the list and one would lose the other. */
let writing: Promise<void> = Promise.resolve();

function add(change: Partial<Retired>): Promise<void> {
    const next = writing.then(() => write(change));
    writing = next.catch(() => undefined);
    return next;
}

async function write(change: Partial<Retired>): Promise<void> {
    const r = await loadRetired();
    const merge = (have: string[], more: string[] = []) => [...have.filter((x) => !more.includes(x)), ...more].slice(-MAX);
    await SecureStore.setItemAsync(
        KEY,
        JSON.stringify({
            ivrJtis: merge(r.ivrJtis, change.ivrJtis),
            ivrs: merge(r.ivrs, change.ivrs),
            proofJtis: merge(r.proofJtis, change.proofJtis),
        }),
    );
}

/** Remember an ID check the identity verifier no longer accepts. */
export function retireIvrRecord(jti: string, ivr: string): Promise<void> {
    return add({ ivrJtis: jti ? [jti] : [], ivrs: ivr ? [ivr] : [] });
}

/** The jti of a proof JWS, or '' when it cannot be read. */
export function proofJtiOf(proof: string): string {
    try {
        const p = JSON.parse(new TextDecoder().decode(base64urlToBytes(proof.split('.')[1] ?? '')));
        return typeof p?.jti === 'string' ? p.jti : '';
    } catch {
        return '';
    }
}

/** Remember an attribute proof the attribute verifier no longer accepts. */
export function retireProofJti(proof: string): Promise<void> {
    const jti = proofJtiOf(proof);
    return jti ? add({ proofJtis: [jti] }) : Promise.resolve();
}

/** Whether an ID check record is one the identity verifier no longer accepts. */
export function isRetiredIvrRecord(r: Retired, record: { jti: string; ivr: string }): boolean {
    return r.ivrJtis.includes(record.jti) || r.ivrs.includes(record.ivr);
}

const OLD_PROOFS_CHECKED_KEY = 'privasys.old-proofs-checked-at';

/** When the verifier was last asked whether it passed its cut-off (ms), or 0. */
export async function oldProofsCheckedAt(): Promise<number> {
    return Number((await SecureStore.getItemAsync(OLD_PROOFS_CHECKED_KEY)) ?? 0) || 0;
}

export async function setOldProofsCheckedAt(ms: number): Promise<void> {
    await SecureStore.setItemAsync(OLD_PROOFS_CHECKED_KEY, String(ms));
}

/** Forget the list, and when the verifier was last asked. Part of the wallet wipe. */
export async function clearRetiredArtefacts(): Promise<void> {
    await SecureStore.deleteItemAsync(KEY);
    await SecureStore.deleteItemAsync(OLD_PROOFS_CHECKED_KEY);
}
