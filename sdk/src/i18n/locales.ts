// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

/**
 * The languages the SDK speaks: the wallet's, so a person reads the same
 * words on the page and on their phone. Only en-GB is built in; every other
 * language is a pack, pinned by its digest (manifest.ts).
 */

/** The built-in language, and the answer to anything not on the list. */
export const FALLBACK_LOCALE = 'en-GB';

/** Every tag the SDK knows, as the wallet names them. */
export const LOCALES: readonly string[] = Object.freeze([
    'en-GB', 'bg', 'cs', 'cy', 'da', 'de', 'el', 'es', 'et', 'fi', 'fr', 'ga', 'hr',
    'hu', 'it', 'lt', 'lv', 'mt', 'nl', 'pl', 'pt', 'ro', 'ru', 'sk', 'sl', 'sv',
]);

const BY_TAG = new Map(LOCALES.map((l) => [l.toLowerCase(), l]));
const BY_BASE = new Map(LOCALES.map((l) => [l.split('-')[0].toLowerCase(), l]));

/** A tag as a browser or a page may write it: letters, digits, '-' or '_'. */
const TAG = /^[A-Za-z]{2,8}(?:[-_][A-Za-z0-9]{1,8})*$/;

function one(tag: unknown): string | undefined {
    if (typeof tag !== 'string' || tag.length > 35 || !TAG.test(tag)) return undefined;
    return BY_TAG.get(tag.toLowerCase()) ?? BY_BASE.get(tag.split(/[-_]/)[0].toLowerCase());
}

/**
 * The language to use for what a page or a browser asks for: the first tag
 * of `input` the SDK speaks, exactly or by its language alone (`de-AT` is
 * `de`, `pt-BR` is `pt`, `en-US` is `en-GB`), else en-GB. Only an entry of
 * {@link LOCALES} ever comes out, never the input.
 */
export function negotiate(input: unknown): string {
    const list = typeof input === 'string' ? [input] : Array.isArray(input) ? input.slice(0, 16) : [];
    for (const tag of list) {
        const hit = one(tag);
        if (hit) return hit;
    }
    return FALLBACK_LOCALE;
}
