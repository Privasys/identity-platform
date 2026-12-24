// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * What an app policy says about where the app's data key may live, and what
 * it changes against the policy in force.
 *
 * Two sources, trusted differently:
 *
 * - The new document is bound: its bytes hash to what the approval signs
 *   (checkAppPolicy). Its vault builds are read from it and shown on every
 *   card. That line is what the holder can rely on.
 * - The policy in force (`current_document`) is relayed by whoever asked for
 *   the approval and bound by nothing. It is read only to ADD lines naming
 *   what is removed or added. A relay can hide a removal by sending a doctored
 *   current document, so these lines are never the holder's only view: the
 *   bound vault builds line is always there. A missing or unreadable current
 *   document adds nothing, and nothing here ever says "unchanged" from it.
 *
 * The runtime's merge rules (enclave-os-virtual internal/apppolicy/store.go)
 * decide what a field's absence means: a document that names no valid
 * constellation, no owners or no allowed_callers keeps the ones in force, and
 * one without domains keeps them, while an explicit empty domains list
 * removes them all. A change is only computed for a field the document sets.
 */

export interface ListChange {
    added: string[];
    removed: string[];
}

export interface AppPolicyChanges {
    builds?: ListChange;
    owners?: ListChange;
    domains?: ListChange;
    /** allowed_callers is set and differs from the one in force. */
    callers?: true;
}

export interface AppPolicyView {
    /** The vault builds the document pins, or null when it names none (the ones in force are kept). */
    builds: string[] | null;
    /** From the relayed policy in force: additive only, empty when it was missing or unreadable. */
    changes: AppPolicyChanges;
}

const isObject = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);

function parse(v: unknown): Record<string, unknown> | null {
    let o = v;
    if (typeof v === 'string') {
        try {
            o = JSON.parse(v);
        } catch {
            return null;
        }
    }
    return isObject(o) ? o : null;
}

const uniq = (xs: string[]) => [...new Set(xs)];

/**
 * The vault measurements a constellation names: its mrenclave and builds,
 * blanks left out, as the runtime's Constellation.builds() reads them. Null
 * when it names none, which the runtime treats as no constellation.
 */
export function constellationBuilds(c: unknown): string[] | null {
    if (!isObject(c)) return null;
    const all = [c.mrenclave, ...(Array.isArray(c.builds) ? c.builds : [])];
    const out = uniq(all.filter((b): b is string => typeof b === 'string').map((b) => b.trim().toLowerCase()).filter(Boolean));
    return out.length > 0 ? out : null;
}

function strings(v: unknown): string[] | null {
    if (!Array.isArray(v)) return null;
    return uniq(v.filter((x): x is string => typeof x === 'string').map((x) => x.trim()).filter(Boolean));
}

function diff(next: string[], current: string[]): ListChange | undefined {
    const added = next.filter((x) => !current.includes(x));
    const removed = current.filter((x) => !next.includes(x));
    return added.length || removed.length ? { added, removed } : undefined;
}

/** JSON with its object keys sorted, so two encodings of one value compare equal. */
function canonical(v: unknown): string {
    if (Array.isArray(v)) return `[${v.map(canonical).join(',')}]`;
    if (isObject(v)) {
        return `{${Object.keys(v)
            .sort()
            .map((k) => `${JSON.stringify(k)}:${canonical(v[k])}`)
            .join(',')}}`;
    }
    return JSON.stringify(v) ?? 'null';
}

/** The card's view of an app policy: `document` is the bound one, `currentSent` the relayed one in force. */
export function appPolicyView(document: string, currentSent: unknown): AppPolicyView {
    const doc = parse(document);
    if (!doc) return { builds: null, changes: {} };
    const builds = constellationBuilds(doc.constellation);
    const changes: AppPolicyChanges = {};
    const cur = currentSent === undefined || currentSent === null || currentSent === '' ? null : parse(currentSent);
    if (cur) {
        if (builds) {
            const c = diff(builds, constellationBuilds(cur.constellation) ?? []);
            if (c) changes.builds = c;
        }
        const owners = strings(doc.owners);
        if (owners && owners.length > 0) {
            const c = diff(owners, strings(cur.owners) ?? []);
            if (c) changes.owners = c;
        }
        if (doc.domains !== undefined) {
            const domains = (strings(doc.domains) ?? []).map((d) => d.toLowerCase());
            const c = diff(domains, (strings(cur.domains) ?? []).map((d) => d.toLowerCase()));
            if (c) changes.domains = c;
        }
        if (doc.allowed_callers !== undefined && canonical(doc.allowed_callers) !== canonical(cur.allowed_callers)) {
            changes.callers = true;
        }
    }
    return { builds, changes };
}
