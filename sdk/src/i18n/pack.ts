// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

/**
 * The check a language pack passes, when it is built and each time the frame
 * loads it: exactly the keys of the English, every value plain text with the
 * same placeholders as the English, and no character that is not seen. A
 * pack that fails anywhere is refused whole, and the words stay English.
 */

import { hasHiddenChars } from './hidden-chars';

export type Catalogue = Readonly<Record<string, string>>;

/** The longest value a pack may hold. */
export const MAX_VALUE = 2000;

const own = (o: object, k: string): boolean => Object.prototype.hasOwnProperty.call(o, k);

/** The placeholders of a value, `{name}`, sorted and once each. */
export function placeholders(s: string): string[] {
    return [...new Set([...s.matchAll(/\{([a-z][a-z0-9-]*)\}/g)].map((m) => m[1]))].sort();
}

/**
 * `pack` as a catalogue when it has exactly `base`'s keys, each a string of
 * at most {@link MAX_VALUE} characters, empty exactly where `base`'s is, with the same placeholders as `base`'s
 * value and no hidden character; else null, with why in `problems` when
 * given. The catalogue is a new object holding `base`'s keys only.
 */
export function checkPack(pack: unknown, base: Catalogue, problems?: string[]): Catalogue | null {
    const fail = (why: string): null => {
        problems?.push(why);
        return null;
    };
    if (pack === null || typeof pack !== 'object' || Array.isArray(pack)) return fail('not an object');
    const p = pack as Record<string, unknown>;
    for (const k of Object.keys(p)) if (!own(base, k)) return fail(`extra key ${JSON.stringify(k)}`);
    const out: Record<string, string> = {};
    for (const k of Object.keys(base)) {
        if (!own(p, k)) return fail(`missing key ${k}`);
        const v = p[k];
        if (typeof v !== 'string') return fail(`${k}: not a string`);
        if (v.length > MAX_VALUE) return fail(`${k}: too long`);
        // Empty exactly where the English is (a screen with no line under its heading).
        if (!v !== !base[k]) return fail(`${k}: empty where the English is not, or not where it is`);
        if (hasHiddenChars(v)) return fail(`${k}: a hidden character`);
        if (placeholders(v).join() !== placeholders(base[k]).join()) return fail(`${k}: placeholders differ`);
        out[k] = v;
    }
    return Object.freeze(out);
}

/** The bytes a pack is served as and pinned by: its checked catalogue, in
 *  the English's key order, as JSON. */
export function packBytes(catalogue: Catalogue, base: Catalogue): string {
    const ordered: Record<string, string> = {};
    for (const k of Object.keys(base)) ordered[k] = catalogue[k];
    return JSON.stringify(ordered);
}
