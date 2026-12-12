// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

import { escapeHiddenChars, hasHiddenChars, withoutHiddenChars } from '@/utils/hidden-chars';

describe('characters that are not seen', () => {
    it('are every Cc, Cf, Zl and Zp code point, and nothing else outside the surrogates', () => {
        const unicode = /^[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]$/u;
        const missed: string[] = [];
        const extra: string[] = [];
        for (let cp = 0; cp <= 0x10ffff; cp++) {
            if (cp >= 0xd800 && cp <= 0xdfff) continue;
            const c = String.fromCodePoint(cp);
            const want = unicode.test(c);
            const got = hasHiddenChars(c);
            if (want && !got) missed.push(cp.toString(16));
            if (got && !want) extra.push(cp.toString(16));
        }
        expect(missed).toEqual([]);
        expect(extra).toEqual([]);
    });

    it('include a lone surrogate, but not a pair', () => {
        expect(hasHiddenChars('a\ud800b')).toBe(true);
        expect(hasHiddenChars('a\udc00')).toBe(true);
        expect(hasHiddenChars('a😀b')).toBe(false);
    });

    it('come out, or are written as escapes, leaving the rest as it is', () => {
        expect(withoutHiddenChars('\u202EAda\u202C 😀')).toBe('Ada 😀');
        expect(escapeHiddenChars('{\n  "label": "\u202EAda"\n}')).toBe('{\n  "label": "\\u202eAda"\n}');
        expect(escapeHiddenChars('Ada\u{E0041}')).toBe('Ada\\udb40\\udc41');
    });
});
