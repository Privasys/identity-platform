// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

import {
    base64urlToBytes,
    bytesToBase64url,
    bytesToHex,
    dashedUuid,
    hexToBytes,
    hexToBytesOrNull,
    undashedUuid,
} from '@/utils/encoding';

describe('bytesToHex', () => {
    it('writes two lowercase digits per byte', () => {
        expect(bytesToHex(new Uint8Array([0, 1, 0x0f, 0x10, 0xab, 0xff]))).toBe('00010f10abff');
    });
    it('writes nothing for no bytes', () => {
        expect(bytesToHex(new Uint8Array(0))).toBe('');
    });
    it('agrees with Node on every byte value', () => {
        const all = Uint8Array.from({ length: 256 }, (_, i) => i);
        expect(bytesToHex(all)).toBe(Buffer.from(all).toString('hex'));
    });
});

describe('hexToBytes and hexToBytesOrNull', () => {
    it('reads lower and upper case', () => {
        expect(Array.from(hexToBytes('00ff10Ab'))).toEqual([0, 255, 16, 171]);
        expect(Array.from(hexToBytesOrNull('ABCDEF') ?? [])).toEqual([0xab, 0xcd, 0xef]);
    });
    it('reads the empty string as zero bytes', () => {
        expect(hexToBytes('').length).toBe(0);
        expect(hexToBytesOrNull('')?.length).toBe(0);
    });
    it('round-trips with bytesToHex', () => {
        const all = Uint8Array.from({ length: 256 }, (_, i) => 255 - i);
        expect(hexToBytes(bytesToHex(all))).toEqual(all);
    });
    it.each([
        ['an odd length', 'abc'],
        ['a single digit', 'a'],
        ['a letter past f', '0g'],
        ['a leading non-digit', 'g0'],
        ['a space', 'ab cd'],
        ['a 0x prefix', '0xab'],
        ['a sign', '-1'],
        ['a trailing newline', 'ab\n'],
    ])('refuses %s', (_why, bad) => {
        expect(hexToBytesOrNull(bad)).toBeNull();
        expect(() => hexToBytes(bad)).toThrow('not hex');
    });
});

describe('dashedUuid and undashedUuid', () => {
    const bare = '0123456789abcdef0123456789abcdef';
    const dashed = '01234567-89ab-cdef-0123-456789abcdef';

    it('dashes 32 hex digits as 8-4-4-4-12', () => {
        expect(dashedUuid(bare)).toBe(dashed);
    });
    it('only inserts dashes, leaving case and length to the caller', () => {
        expect(dashedUuid('0123456789ABCDEF0123456789ABCDEF')).toBe('01234567-89AB-CDEF-0123-456789ABCDEF');
        expect(dashedUuid('abc')).toBe('abc----');
    });
    it('strips dashes and lowercases', () => {
        expect(undashedUuid(dashed)).toBe(bare);
        expect(undashedUuid(dashed.toUpperCase())).toBe(bare);
        expect(undashedUuid(bare)).toBe(bare);
    });
    it('does not check the result is an id', () => {
        expect(undashedUuid(' A-B ')).toBe(' ab ');
        expect(undashedUuid('')).toBe('');
    });
    it('round-trips', () => {
        expect(dashedUuid(undashedUuid(dashed))).toBe(dashed);
    });
});

describe('base64url', () => {
    it('round-trips every length up to a few blocks', () => {
        for (let n = 0; n < 10; n++) {
            const bytes = Uint8Array.from({ length: n }, (_, i) => (i * 97 + 251) & 255);
            const s = bytesToBase64url(bytes);
            expect(s).toBe(Buffer.from(bytes).toString('base64url'));
            expect(base64urlToBytes(s)).toEqual(bytes);
        }
    });
});
