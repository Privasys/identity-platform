// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

/**
 * Characters that change how text reads without being seen: controls (Cc),
 * format characters (Cf: bidirectional marks and isolates, zero-width
 * characters, tags), line and paragraph separators, and a lone surrogate.
 * The same list as the wallet's (wallet/src/utils/hidden-chars.ts), written
 * out rather than as \p{Cf}, which not every engine reads. A test checks it
 * against \p{Cc}, \p{Cf}, \p{Zl}, \p{Zp}.
 */
export const HIDDEN_RANGES: readonly (readonly [number, number])[] = [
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

/** Whether `s` holds a character that is not seen, or a lone surrogate. */
export function hasHiddenChars(s: string): boolean {
    for (const c of s) {
        const cp = c.codePointAt(0)!;
        if (HIDDEN_RANGES.some(([lo, hi]) => cp >= lo && cp <= hi)) return true;
    }
    return false;
}
