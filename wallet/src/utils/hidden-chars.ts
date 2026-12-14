// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Characters that change how text reads without being seen: controls (Cc),
 * format characters (Cf: bidirectional marks and isolates, zero-width
 * characters, tags), line and paragraph separators, and a lone surrogate,
 * which renders as a replacement character and encodes like any other.
 *
 * Wherever the wallet shows text another party wrote as a name the holder
 * relies on (an approver, a provider, a build), text that holds one of these
 * is not shown as it is: a label that reads like another one is how a request
 * passes one person off as another.
 */

/**
 * The Cc, Cf, Zl and Zp code points of Unicode 16, and the surrogates,
 * written out rather than as \p{Cf}, which not every engine the app runs on
 * reads. The test checks this list against \p{Cc}, \p{Cf}, \p{Zl}, \p{Zp}.
 */
const HIDDEN_RANGES: readonly (readonly [number, number])[] = [
    [0x0000, 0x001f],
    [0x007f, 0x009f],
    [0x00ad, 0x00ad],
    [0x0600, 0x0605],
    [0x061c, 0x061c],
    [0x06dd, 0x06dd],
    [0x070f, 0x070f],
    [0x0890, 0x0891],
    [0x08e2, 0x08e2],
    [0x180e, 0x180e],
    [0x200b, 0x200f],
    [0x2028, 0x202e],
    [0x2060, 0x2064],
    [0x2066, 0x206f],
    [0xd800, 0xdfff], // only ever alone here: a pair is one code point
    [0xfeff, 0xfeff],
    [0xfff9, 0xfffb],
    [0x110bd, 0x110bd],
    [0x110cd, 0x110cd],
    [0x13430, 0x1343f],
    [0x1bca0, 0x1bca3],
    [0x1d173, 0x1d17a],
    [0xe0001, 0xe0001],
    [0xe0020, 0xe007f],
];

function hiddenCodePoint(cp: number): boolean {
    return HIDDEN_RANGES.some(([lo, hi]) => cp >= lo && cp <= hi);
}

/** Each code point of `s`; a lone surrogate comes out on its own. */
const codePoints = (s: string): string[] => Array.from(s);

/** Whether `s` holds a character that is not seen, or a lone surrogate. */
export function hasHiddenChars(s: string): boolean {
    return codePoints(s).some((c) => hiddenCodePoint(c.codePointAt(0)!));
}

/** `s` with every character that is not seen taken out. */
export function withoutHiddenChars(s: string): string {
    return codePoints(s)
        .filter((c) => !hiddenCodePoint(c.codePointAt(0)!))
        .join('');
}

/** `s` with every character that is not seen written as a visible \u escape, except newlines. */
export function escapeHiddenChars(s: string, keep: string = '\n'): string {
    return codePoints(s)
        .map((c) =>
            keep.includes(c) || !hiddenCodePoint(c.codePointAt(0)!)
                ? c
                : Array.from({ length: c.length }, (_, i) => `\\u${c.charCodeAt(i).toString(16).padStart(4, '0')}`).join(''),
        )
        .join('');
}

/** Marks a name that is not shown as it was written. */
export const HIDDEN_MARK = '⚠ ';

/**
 * An app's name as a consent or approval screen shows it: as it is, unless it
 * holds a character that is not seen, which could make it read like another
 * app's name. Then the host it was reached at, marked, takes its place.
 * Undefined for no name.
 */
export function appNameOrHost(name: string | null | undefined, host: string): string | undefined {
    if (!name) return undefined;
    return hasHiddenChars(name) ? `${HIDDEN_MARK}${host}` : name;
}

/** A name with each character that is not seen written out, marked; as it is otherwise. */
export function markedName(name: string): string {
    return hasHiddenChars(name) ? `${HIDDEN_MARK}${escapeHiddenChars(name, '')}` : name;
}
