// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * One holder record statement: its exact text, a strict parser, and its
 * signature.
 *
 *   privasys-holder-statement/v1
 *   <holder_id>
 *   <seq>                0 for the genesis, then +1 along its line
 *   <prev>               hex SHA-256 of the previous statement's text; genesis: -
 *   <kind>               genesis | add_device | remove_device | move_root
 *   <root_epoch>         the record's root epoch the statement is made at; genesis: 0
 *   <signer>             root | <device_id>
 *   <body>               per kind, below
 *   <issued_at>          Unix seconds
 *
 * Bodies:
 *   genesis        root_pub hex; device count; one line per device, sorted by
 *                  device_id: "device_id approval_key_hex receive_key_hex attestation"
 *   add_device     device_id; approval_key_hex; receive_key_hex; attestation
 *   remove_device  device_id
 *   move_root      new_root_pub hex; new_root_epoch; sealed, which is "-" or a
 *                  count line then one "device_id ciphertext_b64u" line per
 *                  phone, sorted by device_id
 *
 * UTF-8, lines joined by "\n", no trailing newline. Integers are decimal with
 * no leading zeros. Hex is lowercase. A missing value is "-". The parser
 * refuses anything that does not rebuild to the same text, so one meaning
 * has exactly one text and one hash.
 *
 * Keys are SEC1 uncompressed P-256 (approval and receive) and 32-byte Ed25519
 * (roots). An attestation is base64url or "-".
 *
 * Signatures, base64url without padding, over the text bytes:
 *   root      Ed25519 (64 bytes), verified strictly (RFC 8032, not ZIP-215)
 *   a device  ECDSA P-256 with SHA-256, ASN.1 DER, with the device's pinned
 *             approval key; a high-S signature is accepted, as phones'
 *             keystores make them
 */

import { ed25519 } from '@noble/curves/ed25519.js';
import { p256 } from '@noble/curves/nist.js';

import { base64urlToBytes, bytesToBase64url, hexToBytes } from '@/utils/encoding';

import { deviceId, HEX64, utf8 } from './ids';

export const STATEMENT_DOMAIN = 'privasys-holder-statement/v1';

export const STATEMENT_KINDS = ['genesis', 'add_device', 'remove_device', 'move_root'] as const;
export type StatementKind = (typeof STATEMENT_KINDS)[number];

/** A phone as the record pins it. Keys are lowercase hex. */
export interface DeviceEntry {
    deviceId: string;
    /** SEC1 uncompressed P-256, 130 hex digits. */
    approvalKey: string;
    /** SEC1 uncompressed P-256, 130 hex digits. */
    receiveKey: string;
    /** The platform's key attestation, base64url, or null when none. */
    attestation: string | null;
}

/** The new epoch secret sealed to one remaining phone. Kept opaque. */
export interface SealedEntry {
    deviceId: string;
    /** base64url. */
    ciphertext: string;
}

/** `root`, or the device_id of the phone that signs. */
export type Signer = 'root' | string;

interface Header {
    holderId: string;
    seq: number;
    /** hex SHA-256 of the previous statement's text; null for the genesis. */
    prev: string | null;
    rootEpoch: number;
    signer: Signer;
    issuedAt: number;
}

export type HolderStatement =
    | (Header & { kind: 'genesis'; rootPub: string; devices: DeviceEntry[] })
    | (Header & { kind: 'add_device'; device: DeviceEntry })
    | (Header & { kind: 'remove_device'; deviceId: string })
    | (Header & {
          kind: 'move_root';
          newRootPub: string;
          newRootEpoch: number;
          sealed: SealedEntry[] | null;
      });

/** A statement as it travels: its exact text and the signature over it. */
export interface SignedStatement {
    text: string;
    /** base64url: Ed25519 for `root`, DER ECDSA P-256 for a device. */
    signature: string;
}

/** Why a statement or a record was refused. `code` is stable; `message` is for people. */
export class HolderRecordError extends Error {
    constructor(
        public readonly code: string,
        message: string
    ) {
        super(`holder record: ${message}`);
        this.name = 'HolderRecordError';
    }
}

function fail(code: string, message: string): never {
    throw new HolderRecordError(code, message);
}

const P256_HEX = /^04[0-9a-f]{128}$/;
const B64U = /^[A-Za-z0-9_-]+$/;
const DECIMAL = /^(0|[1-9][0-9]*)$/;

function checkInteger(name: string, n: number): string {
    if (!Number.isSafeInteger(n) || n < 0) fail('malformed', `${name} is not a whole number`);
    return String(n);
}

function checkHex64(name: string, v: string): string {
    if (!HEX64.test(v)) fail('malformed', `${name} is not 64 lowercase hex digits`);
    return v;
}

function checkP256(name: string, v: string): string {
    if (!P256_HEX.test(v))
        fail('malformed', `${name} is not a lowercase SEC1 uncompressed P-256 key`);
    try {
        p256.Point.fromHex(v).assertValidity();
    } catch {
        fail('malformed', `${name} is not a point on P-256`);
    }
    return v;
}

function checkEd25519(name: string, v: string): string {
    checkHex64(name, v);
    try {
        ed25519.Point.fromHex(v);
    } catch {
        fail('malformed', `${name} is not an Ed25519 public key`);
    }
    return v;
}

function checkB64u(name: string, v: string): string {
    if (!B64U.test(v)) fail('malformed', `${name} is not base64url`);
    return v;
}

function checkDevice(d: DeviceEntry): void {
    checkHex64('device_id', d.deviceId);
    checkP256('approval key', d.approvalKey);
    checkP256('receive key', d.receiveKey);
    if (d.attestation !== null) checkB64u('attestation', d.attestation);
    if (deviceId(hexToBytes(d.approvalKey)) !== d.deviceId) {
        fail('malformed', 'a device_id is not the hash of its approval key');
    }
}

function checkSortedUnique(name: string, ids: string[]): void {
    for (let i = 1; i < ids.length; i++) {
        if (!((ids[i - 1] as string) < (ids[i] as string)))
            fail('malformed', `${name} are not distinct and sorted`);
    }
}

/** The statement's exact text. Throws on any value the form does not allow. */
export function statementText(s: HolderStatement): string {
    checkHex64('holder_id', s.holderId);
    checkInteger('seq', s.seq);
    checkInteger('root_epoch', s.rootEpoch);
    checkInteger('issued_at', s.issuedAt);
    if (!STATEMENT_KINDS.includes(s.kind)) fail('malformed', 'unknown kind');
    if (s.signer !== 'root') checkHex64('signer', s.signer);
    if (s.kind === 'genesis') {
        if (s.seq !== 0 || s.prev !== null || s.rootEpoch !== 0 || s.signer !== 'root') {
            fail('malformed', 'a genesis is seq 0, with no prev, at epoch 0, signed by its root');
        }
    } else {
        if (s.seq === 0 || s.prev === null)
            fail('malformed', 'only a genesis is seq 0 with no prev');
        checkHex64('prev', s.prev);
    }

    const body: string[] = [];
    switch (s.kind) {
        case 'genesis': {
            body.push(checkEd25519('root_pub', s.rootPub), String(s.devices.length));
            s.devices.forEach(checkDevice);
            checkSortedUnique(
                'genesis devices',
                s.devices.map((d) => d.deviceId)
            );
            for (const d of s.devices) {
                body.push(`${d.deviceId} ${d.approvalKey} ${d.receiveKey} ${d.attestation ?? '-'}`);
            }
            break;
        }
        case 'add_device':
            checkDevice(s.device);
            body.push(
                s.device.deviceId,
                s.device.approvalKey,
                s.device.receiveKey,
                s.device.attestation ?? '-'
            );
            break;
        case 'remove_device':
            body.push(checkHex64('device_id', s.deviceId));
            break;
        case 'move_root': {
            body.push(
                checkEd25519('new_root_pub', s.newRootPub),
                checkInteger('new_root_epoch', s.newRootEpoch)
            );
            if (s.newRootEpoch !== s.rootEpoch + 1)
                fail('malformed', 'new_root_epoch is not root_epoch + 1');
            if (s.sealed === null) {
                body.push('-');
            } else {
                if (s.sealed.length === 0) fail('malformed', 'an empty sealed list is written "-"');
                s.sealed.forEach((e) => {
                    checkHex64('sealed device_id', e.deviceId);
                    checkB64u('sealed ciphertext', e.ciphertext);
                });
                checkSortedUnique(
                    'sealed devices',
                    s.sealed.map((e) => e.deviceId)
                );
                body.push(
                    String(s.sealed.length),
                    ...s.sealed.map((e) => `${e.deviceId} ${e.ciphertext}`)
                );
            }
            break;
        }
    }

    return [
        STATEMENT_DOMAIN,
        s.holderId,
        String(s.seq),
        s.prev ?? '-',
        s.kind,
        String(s.rootEpoch),
        s.signer,
        ...body,
        String(s.issuedAt)
    ].join('\n');
}

/** A reader over the lines of a text that refuses anything out of form. */
class Lines {
    private i = 0;
    constructor(private readonly lines: string[]) {}
    next(name: string): string {
        const v = this.lines[this.i++];
        if (v === undefined) fail('malformed', `the text ends before ${name}`);
        return v;
    }
    integer(name: string): number {
        const v = this.next(name);
        if (!DECIMAL.test(v)) fail('malformed', `${name} is not a decimal integer`);
        const n = Number(v);
        if (!Number.isSafeInteger(n)) fail('malformed', `${name} is too large`);
        return n;
    }
    /** The lines left before the final issued_at line. */
    remainingBeforeLast(): number {
        return this.lines.length - this.i - 1;
    }
    done(): boolean {
        return this.i === this.lines.length;
    }
}

function splitFields(line: string, count: number, name: string): string[] {
    const f = line.split(' ');
    if (f.length !== count) fail('malformed', `${name} does not have ${count} fields`);
    return f;
}

/** Parse a statement's text. Strict: anything that would not rebuild to the same text is refused. */
export function parseStatement(text: string): HolderStatement {
    if (typeof text !== 'string' || text.includes('\r'))
        fail('malformed', 'a statement is text without carriage returns');
    const r = new Lines(text.split('\n'));
    if (r.next('the domain') !== STATEMENT_DOMAIN) fail('malformed', 'not a holder statement');
    const holderId = r.next('holder_id');
    const seq = r.integer('seq');
    const prevLine = r.next('prev');
    const kind = r.next('kind') as StatementKind;
    if (!STATEMENT_KINDS.includes(kind)) fail('malformed', 'unknown kind');
    const rootEpoch = r.integer('root_epoch');
    const signer = r.next('signer');
    const prev = prevLine === '-' ? null : prevLine;
    const header = { holderId, seq, prev, rootEpoch, signer };

    let s: HolderStatement;
    switch (kind) {
        case 'genesis': {
            const rootPub = r.next('root_pub');
            const count = r.integer('device count');
            if (count !== r.remainingBeforeLast())
                fail('malformed', 'the device count does not match its lines');
            const devices: DeviceEntry[] = [];
            for (let i = 0; i < count; i++) {
                const [id, approvalKey, receiveKey, att] = splitFields(
                    r.next('a device'),
                    4,
                    'a genesis device line'
                );
                devices.push({
                    deviceId: id as string,
                    approvalKey: approvalKey as string,
                    receiveKey: receiveKey as string,
                    attestation: att === '-' ? null : (att as string)
                });
            }
            s = { ...header, kind, rootPub, devices, issuedAt: 0 };
            break;
        }
        case 'add_device': {
            const id = r.next('device_id');
            const approvalKey = r.next('approval key');
            const receiveKey = r.next('receive key');
            const att = r.next('attestation');
            s = {
                ...header,
                kind,
                device: {
                    deviceId: id,
                    approvalKey,
                    receiveKey,
                    attestation: att === '-' ? null : att
                },
                issuedAt: 0
            };
            break;
        }
        case 'remove_device':
            s = { ...header, kind, deviceId: r.next('device_id'), issuedAt: 0 };
            break;
        case 'move_root': {
            const newRootPub = r.next('new_root_pub');
            const newRootEpoch = r.integer('new_root_epoch');
            const first = r.next('sealed');
            let sealed: SealedEntry[] | null = null;
            if (first !== '-') {
                if (!DECIMAL.test(first)) fail('malformed', 'sealed is not "-" or a count');
                const count = Number(first);
                if (count !== r.remainingBeforeLast())
                    fail('malformed', 'the sealed count does not match its lines');
                sealed = [];
                for (let i = 0; i < count; i++) {
                    const [id, ciphertext] = splitFields(
                        r.next('a sealed line'),
                        2,
                        'a sealed line'
                    );
                    sealed.push({ deviceId: id as string, ciphertext: ciphertext as string });
                }
            }
            s = { ...header, kind, newRootPub, newRootEpoch, sealed, issuedAt: 0 };
            break;
        }
    }
    s.issuedAt = r.integer('issued_at');
    if (!r.done()) fail('malformed', 'the text has lines after issued_at');
    // One meaning, one text: whatever the checks above let through must rebuild exactly.
    if (statementText(s) !== text) fail('malformed', 'the text is not in its one exact form');
    return s;
}

/** Sign a statement's text with the holder's root (Ed25519). Returns base64url. */
export function signAsRoot(text: string, rootSecretKey: Uint8Array): string {
    return bytesToBase64url(ed25519.sign(utf8(text), rootSecretKey));
}

/**
 * Sign a statement's text with a phone's approval key. The key never leaves
 * the phone's secure hardware: `sign` is the native call, which shows the
 * phone's own user authentication and returns a DER ECDSA P-256 signature
 * over SHA-256 of the bytes it is given.
 */
export async function signAsDevice(
    text: string,
    sign: (text: Uint8Array) => Promise<Uint8Array>
): Promise<string> {
    return bytesToBase64url(await sign(utf8(text)));
}

function decodeSignature(signature: string): Uint8Array | null {
    if (typeof signature !== 'string' || !B64U.test(signature)) return null;
    try {
        return base64urlToBytes(signature);
    } catch {
        return null;
    }
}

/** Whether an Ed25519 signature (base64url) over a text verifies with a root key (hex). */
export function verifyRootSignature(text: string, signature: string, rootPub: string): boolean {
    const sig = decodeSignature(signature);
    if (!sig || sig.length !== 64) return false;
    try {
        return ed25519.verify(sig, utf8(text), hexToBytes(rootPub), { zip215: false });
    } catch {
        return false;
    }
}

/** Whether a DER ECDSA P-256 SHA-256 signature (base64url) over a text verifies with an approval key (hex). */
export function verifyDeviceSignature(
    text: string,
    signature: string,
    approvalKey: string
): boolean {
    const sig = decodeSignature(signature);
    if (!sig) return false;
    try {
        return p256.verify(sig, utf8(text), hexToBytes(approvalKey), {
            format: 'der',
            lowS: false
        });
    } catch {
        return false;
    }
}
