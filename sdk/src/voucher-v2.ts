// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

/**
 * Voucher version 2 (sealed-sessions-wire-v3.md §4): the voucher of a session
 * on wire v3. Its keys carry their algorithm and it states the lowest wire
 * version the enclave accepts.
 *
 * The frame does not check the voucher's signatures: privasys.id checked the
 * holder's and countersigned them, and the enclave checks both before it
 * answers. The frame reads the voucher for what it pins: the enclave's two
 * identity keys, which must sign the v3 handshake, and `wire_min`, which
 * forbids any lower version for that voucher. So the parser is strict: one
 * encoding only, every key known, every size right.
 */

import { base64UrlDecode, bytesEqual, cborByteString, cborHeader, cborTextString, cborUint, concat } from './sealed-encoding';

/** The algorithms a voucher v2 names. */
export const ALG_ES256_P256 = 'ES256-P256';
export const ALG_ML_DSA_65 = 'ML-DSA-65';

/** The one wire version a voucher v2 states. */
export const VOUCHER_V2_WIRE_MIN = 3;

const P256_PUBLIC_KEY_LEN = 65;
const ML_DSA_65_PUBLIC_KEY_LEN = 1952;
const MAX_KEYS = 4;
const HASH_LEN = 32;
/** The payload keys of a voucher v2, in their canonical order. */
const KEYS = [1, 2, 3, 4, 5, 7, 8, 9, 11, 12, 13] as const;

export interface VoucherKey {
    alg: string;
    pub: Uint8Array;
}

export interface VoucherV2 {
    v: 2;
    sub: string;
    sid: string;
    workloadDigest: Uint8Array;
    encMeas: Uint8Array;
    quoteHash: Uint8Array;
    notBefore: bigint;
    notAfter: bigint;
    wireMin: number;
    enclaveKeys: VoucherKey[];
    holderKeys: VoucherKey[];
}

export interface VoucherSig {
    alg: string;
    kid: string;
    sig: string;
}

/** A voucher v2 as privasys.id hands it to the frame for one use. */
export interface VoucherV2Envelope {
    v: 2;
    payload: string;
    holder_sigs: VoucherSig[];
    idp_sigs: VoucherSig[];
    bind?: string;
}

/** Encodes a voucher v2 payload in its one canonical form. */
export function encodeVoucherV2(p: VoucherV2): Uint8Array {
    const keys = (list: VoucherKey[]) => concat([
        cborHeader(4, BigInt(list.length)),
        ...list.map((k) => concat([cborHeader(4, 2n), cborTextString(k.alg), cborByteString(k.pub)])),
    ]);
    const entry = (key: number, value: Uint8Array) => concat([cborUint(BigInt(key)), value]);
    return concat([
        cborHeader(5, BigInt(KEYS.length)),
        entry(1, cborUint(BigInt(p.v))),
        entry(2, cborTextString(p.sub)),
        entry(3, cborTextString(p.sid)),
        entry(4, cborByteString(p.workloadDigest)),
        entry(5, cborByteString(p.encMeas)),
        entry(7, cborByteString(p.quoteHash)),
        entry(8, cborUint(p.notBefore)),
        entry(9, cborUint(p.notAfter)),
        entry(11, cborUint(BigInt(p.wireMin))),
        entry(12, keys(p.enclaveKeys)),
        entry(13, keys(p.holderKeys)),
    ]);
}

/**
 * Parses a voucher v2 payload and checks what it states. Throws on anything
 * but the canonical encoding of a voucher this frame can use: an unknown,
 * missing or repeated key, a key out of order, a long integer, an indefinite
 * length, a tag, trailing bytes, invalid UTF-8, a wrong size, an unknown
 * algorithm, or an enclave without both of its identity keys.
 */
export function parseVoucherV2(payload: Uint8Array): VoucherV2 {
    const r = new Reader(payload);
    if (r.head(5) !== BigInt(KEYS.length)) throw new Error('voucher v2: expected a map of 11 keys');
    const at = (want: number) => {
        if (r.head(0) !== BigInt(want)) throw new Error(`voucher v2: expected key ${want}`);
    };
    at(1); const v = r.uint();
    at(2); const sub = r.text();
    at(3); const sid = r.text();
    at(4); const workloadDigest = r.bytes();
    at(5); const encMeas = r.bytes();
    at(7); const quoteHash = r.bytes();
    at(8); const notBefore = r.uint();
    at(9); const notAfter = r.uint();
    at(11); const wireMin = r.uint();
    at(12); const enclaveKeys = r.keys();
    at(13); const holderKeys = r.keys();
    r.end();

    if (v !== 2n) throw new Error(`voucher v2: not a voucher v2 (v=${v})`);
    if (wireMin !== BigInt(VOUCHER_V2_WIRE_MIN)) throw new Error(`voucher v2: wire_min must be ${VOUCHER_V2_WIRE_MIN}`);
    for (const h of [workloadDigest, encMeas, quoteHash]) {
        if (h.byteLength !== HASH_LEN) throw new Error('voucher v2: hash fields must be 32 bytes');
    }
    if (notAfter < notBefore) throw new Error('voucher v2: not_after is before not_before');
    checkKeys('enclave_keys', enclaveKeys);
    if (!keyOf(enclaveKeys, ALG_ES256_P256) || !keyOf(enclaveKeys, ALG_ML_DSA_65)) {
        throw new Error('voucher v2: enclave_keys must hold an ES256-P256 and an ML-DSA-65 key');
    }
    checkKeys('holder_keys', holderKeys);
    if (!keyOf(holderKeys, ALG_ES256_P256)) throw new Error('voucher v2: holder_keys must hold the passkey (ES256-P256)');

    const p: VoucherV2 = {
        v: 2, sub, sid, workloadDigest, encMeas, quoteHash, notBefore, notAfter,
        wireMin: VOUCHER_V2_WIRE_MIN, enclaveKeys, holderKeys,
    };
    // The walk above already refuses most other encodings; this refuses the rest.
    if (!bytesEqual(encodeVoucherV2(p), payload)) throw new Error('voucher v2: not in canonical form');
    return p;
}

/**
 * Parses the envelope privasys.id serves for one use: its shape, and its
 * payload with `parseVoucherV2`. Signatures are carried, not checked.
 */
export function parseVoucherV2Envelope(env: unknown): { envelope: VoucherV2Envelope; voucher: VoucherV2; payload: Uint8Array } {
    if (!env || typeof env !== 'object') throw new Error('voucher v2: no envelope');
    const e = env as Record<string, unknown>;
    if (e.v !== 2) throw new Error('voucher v2: envelope is not version 2');
    if (typeof e.payload !== 'string' || !e.payload) throw new Error('voucher v2: no payload');
    if (e.bind !== undefined && typeof e.bind !== 'string') throw new Error('voucher v2: malformed bind');
    const sigs = (name: string, min: number): VoucherSig[] => {
        const list = e[name];
        if (!Array.isArray(list) || list.length < min || list.length > MAX_KEYS) throw new Error(`voucher v2: malformed ${name}`);
        for (const s of list) {
            if (!s || typeof s !== 'object') throw new Error(`voucher v2: malformed ${name}`);
            const { alg, kid, sig } = s as Record<string, unknown>;
            if (typeof alg !== 'string' || typeof kid !== 'string' || typeof sig !== 'string' || !sig) {
                throw new Error(`voucher v2: malformed ${name}`);
            }
        }
        return list as VoucherSig[];
    };
    const holderSigs = sigs('holder_sigs', 1);
    const idpSigs = sigs('idp_sigs', 1);
    const payload = base64UrlDecode(e.payload);
    const voucher = parseVoucherV2(payload);
    // One holder signature per holder key, in the same order.
    if (holderSigs.length !== voucher.holderKeys.length
        || holderSigs.some((s, i) => s.alg !== voucher.holderKeys[i].alg)) {
        throw new Error('voucher v2: holder_sigs do not match holder_keys');
    }
    return { envelope: e as unknown as VoucherV2Envelope, voucher, payload };
}

/** The public key of `alg` in a list of voucher keys, if there is one. */
export function keyOf(keys: VoucherKey[], alg: string): Uint8Array | undefined {
    return keys.find((k) => k.alg === alg)?.pub;
}

/** Known algorithms of the right size, sorted by algorithm, none twice, one to four. */
function checkKeys(what: string, keys: VoucherKey[]): void {
    if (keys.length === 0 || keys.length > MAX_KEYS) throw new Error(`voucher v2: ${what}: one to ${MAX_KEYS} keys`);
    keys.forEach((k, i) => {
        if (i > 0 && compareBytes(utf8(keys[i - 1].alg), utf8(k.alg)) >= 0) {
            throw new Error(`voucher v2: ${what}: keys must be sorted by algorithm, each once`);
        }
        switch (k.alg) {
            case ALG_ES256_P256:
                // SEC1 uncompressed. The point itself is checked when the key is
                // imported to verify a signature.
                if (k.pub.byteLength !== P256_PUBLIC_KEY_LEN || k.pub[0] !== 0x04) {
                    throw new Error(`voucher v2: ${what}: malformed ${k.alg} key`);
                }
                break;
            case ALG_ML_DSA_65:
                if (k.pub.byteLength !== ML_DSA_65_PUBLIC_KEY_LEN) {
                    throw new Error(`voucher v2: ${what}: ${k.alg} key must be ${ML_DSA_65_PUBLIC_KEY_LEN} bytes`);
                }
                break;
            default:
                throw new Error(`voucher v2: ${what}: unknown algorithm`);
        }
    });
}

const utf8 = (s: string) => new TextEncoder().encode(s);

function compareBytes(a: Uint8Array, b: Uint8Array): number {
    const n = Math.min(a.byteLength, b.byteLength);
    for (let i = 0; i < n; i++) if (a[i] !== b[i]) return a[i] - b[i];
    return a.byteLength - b.byteLength;
}

/** A bounds-checked reader of definite-length CBOR, no tags, no floats. */
class Reader {
    private off = 0;
    constructor(private readonly buf: Uint8Array) {}

    /** The argument of the next item, which must be of major type `major`. */
    head(major: number): bigint {
        const b = this.byte();
        if (b >> 5 !== major) throw new Error(`voucher v2: expected major type ${major}, got ${b >> 5}`);
        const ai = b & 0x1f;
        if (ai < 24) return BigInt(ai);
        const len = ai === 24 ? 1 : ai === 25 ? 2 : ai === 26 ? 4 : ai === 27 ? 8 : 0;
        if (!len) throw new Error('voucher v2: indefinite or reserved length');
        let n = 0n;
        for (let i = 0; i < len; i++) n = (n << 8n) | BigInt(this.byte());
        return n;
    }

    uint(): bigint {
        return this.head(0);
    }

    bytes(): Uint8Array {
        return this.take(this.head(2));
    }

    text(): string {
        return new TextDecoder('utf-8', { fatal: true }).decode(this.take(this.head(3)));
    }

    keys(): VoucherKey[] {
        const n = this.head(4);
        if (n > BigInt(MAX_KEYS)) throw new Error(`voucher v2: more than ${MAX_KEYS} keys`);
        const out: VoucherKey[] = [];
        for (let i = 0n; i < n; i++) {
            if (this.head(4) !== 2n) throw new Error('voucher v2: a key is [alg, pub]');
            out.push({ alg: this.text(), pub: this.bytes() });
        }
        return out;
    }

    end(): void {
        if (this.off !== this.buf.byteLength) throw new Error('voucher v2: trailing bytes');
    }

    private byte(): number {
        if (this.off >= this.buf.byteLength) throw new Error('voucher v2: truncated');
        return this.buf[this.off++];
    }

    private take(len: bigint): Uint8Array {
        if (len > BigInt(this.buf.byteLength - this.off)) throw new Error('voucher v2: truncated');
        const out = this.buf.slice(this.off, this.off + Number(len));
        this.off += Number(len);
        return out;
    }
}
