// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * The ids a holder record names, and the small shared helpers of its forms.
 *
 *   device_id = hex SHA-256("privasys-device-v1\n" || SEC1 uncompressed approval key)
 *   holder_id = hex SHA-256("privasys-holder-v1\n" || 32-byte Ed25519 root key)
 *
 * The domain line is text bytes, the key raw bytes after it. A holder id is
 * fixed for the holder's life: it names the root the record started with,
 * whatever root the record has moved to since.
 */

import { sha256 } from '@noble/hashes/sha2.js';

import { bytesToHex } from '@/utils/encoding';

const DEVICE_DOMAIN = 'privasys-device-v1\n';
const HOLDER_DOMAIN = 'privasys-holder-v1\n';

export const HEX64 = /^[0-9a-f]{64}$/;

export function utf8(s: string): Uint8Array {
    return new TextEncoder().encode(s);
}

function concat(a: Uint8Array, b: Uint8Array): Uint8Array {
    const out = new Uint8Array(a.length + b.length);
    out.set(a, 0);
    out.set(b, a.length);
    return out;
}

/** hex SHA-256 of a text's UTF-8 bytes: a statement's hash, as `prev` and heads name it. */
export function textHash(text: string): string {
    return bytesToHex(sha256(utf8(text)));
}

/** The id of a phone, from its approval public key (65 bytes, SEC1 uncompressed). */
export function deviceId(approvalPubSec1: Uint8Array): string {
    if (approvalPubSec1.length !== 65 || approvalPubSec1[0] !== 0x04) {
        throw new Error('holder record: an approval key is 65 bytes of SEC1 uncompressed P-256');
    }
    return bytesToHex(sha256(concat(utf8(DEVICE_DOMAIN), approvalPubSec1)));
}

/** The id of a holder, from the Ed25519 root key the record starts with (32 bytes). */
export function holderId(rootPub: Uint8Array): string {
    if (rootPub.length !== 32) throw new Error('holder record: a root key is 32 bytes of Ed25519');
    return bytesToHex(sha256(concat(utf8(HOLDER_DOMAIN), rootPub)));
}
