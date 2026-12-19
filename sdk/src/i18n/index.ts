// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

/**
 * The SDK's words. Every string the gate, the device window and the SDK's
 * screens show is a key of the catalogue; en-GB is built in. Values are
 * plain text: `{name}` placeholders are replaced with plain text, or, through
 * {@link tParts}, with nodes the caller built, and nothing is ever parsed as
 * markup.
 */

import EN_GB_JSON from './en-GB.json';

export type Catalogue = Readonly<Record<string, string>>;

/** The built-in catalogue (en-GB). */
export const EN_GB: Catalogue = EN_GB_JSON;

let active: Catalogue = EN_GB;

const own = (o: object, k: string): boolean => Object.prototype.hasOwnProperty.call(o, k);

/** Use a catalogue (a verified pack), or the built-in one with none. A key
 *  the catalogue lacks still reads in English. */
export function setCatalogue(catalogue: Catalogue | null): void {
    active = catalogue ?? EN_GB;
}

/** The raw value of a key, placeholders kept, or undefined for an unknown key. */
export function lookup(key: string): string | undefined {
    if (own(active, key)) return active[key];
    return own(EN_GB, key) ? EN_GB[key] : undefined;
}

const PLACEHOLDER = /\{([a-z][a-z0-9-]*)\}/g;

/** Replace the `{name}` placeholders `vars` names, in one pass: a value put
 *  in is never read for placeholders again. Unknown names stay as written. */
export function fill(s: string, vars?: Readonly<Record<string, string>>): string {
    if (!vars) return s;
    return s.replace(PLACEHOLDER, (m, name: string) => (own(vars, name) ? vars[name] : m));
}

/** The words of a key, as plain text. An unknown key reads as itself. */
export function t(key: string, vars?: Readonly<Record<string, string>>): string {
    return fill(lookup(key) ?? key, vars);
}

/**
 * The words of a key as text and nodes, for a sentence with an element in
 * it (a name in bold, a link): each `{name}` that `parts` names becomes that
 * node, the rest stays text. Empty text between parts is left out.
 */
export function tParts(key: string, parts: Readonly<Record<string, Node | string>>): (Node | string)[] {
    const s = lookup(key) ?? key;
    const out: (Node | string)[] = [];
    let last = 0;
    for (const m of s.matchAll(PLACEHOLDER)) {
        if (!own(parts, m[1])) continue;
        if (m.index! > last) out.push(s.slice(last, m.index));
        out.push(parts[m[1]]);
        last = m.index! + m[0].length;
    }
    if (last < s.length) out.push(s.slice(last));
    return out;
}
