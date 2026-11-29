// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Shared encoding helpers: base64url (RFC 4648 §5, no padding), hex, the
 * dashed and bare spellings of a 128-bit id, and a canonical JSON serialiser.
 * The wallet ships one implementation of each.
 */

const HEX_DIGITS = /^[0-9a-fA-F]*$/;

/** Encode bytes as lowercase hex. */
export function bytesToHex(bytes: Uint8Array): string {
    let out = '';
    for (let i = 0; i < bytes.length; i++) out += (bytes[i] ?? 0).toString(16).padStart(2, '0');
    return out;
}

/**
 * Decode hex (either case) to bytes, or null when the text is not hex: an odd
 * length or any character outside 0-9, a-f, A-F. The empty string is zero bytes.
 */
export function hexToBytesOrNull(hex: string): Uint8Array | null {
    if (hex.length % 2 !== 0 || !HEX_DIGITS.test(hex)) return null;
    const out = new Uint8Array(hex.length / 2);
    for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
    return out;
}

/** Decode hex (either case) to bytes. Throws when the text is not hex, as {@link hexToBytesOrNull} defines it. */
export function hexToBytes(hex: string): Uint8Array {
    const out = hexToBytesOrNull(hex);
    if (!out) throw new Error('not hex');
    return out;
}

/**
 * The dashed 8-4-4-4-12 spelling of a 128-bit id given as 32 hex digits. It
 * only inserts the dashes: the caller checks the input is 32 hex digits.
 */
export function dashedUuid(hex: string): string {
    return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

/**
 * The bare spelling of an id: lower case, dashes removed. It does not check
 * the result is an id: the caller does, where it matters.
 */
export function undashedUuid(id: string): string {
    return id.toLowerCase().replace(/-/g, '');
}

/** Encode bytes as base64url (no padding). */
export function bytesToBase64url(bytes: Uint8Array): string {
    let bin = '';
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i] ?? 0);
    return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/**
 * Encode bytes as STANDARD base64 (RFC 4648 §4, `+/`, padded). For the few
 * wire fields a server decodes with a standard decoder, where base64url would
 * be refused or, worse, silently misread.
 */
export function bytesToBase64(bytes: Uint8Array): string {
    let bin = '';
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i] ?? 0);
    return btoa(bin);
}

/** Decode a base64url string (padding optional) to bytes. */
export function base64urlToBytes(s: string): Uint8Array {
    const std = s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (s.length % 4)) % 4);
    const bin = atob(std);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
}

/**
 * Canonical JSON: keys sorted, compact separators, no whitespace. Matches the
 * verifier's `crypto.canonical_json` so JS and Python serialise identically for
 * ASCII string + integer values.
 */
export function canonicalJson(obj: Record<string, string | number>): string {
    const keys = Object.keys(obj).sort();
    return '{' + keys.map((k) => JSON.stringify(k) + ':' + JSON.stringify(obj[k])).join(',') + '}';
}
