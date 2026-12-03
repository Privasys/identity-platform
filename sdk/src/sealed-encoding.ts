// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

/** The sealed envelope, the CBOR it needs, and base64url. */

export interface SealedEnvelope {
    v: number;
    ctr: bigint;
    ct: Uint8Array;
}

export function encodeSealed(env: SealedEnvelope): Uint8Array {
    // map(3): 0xa3
    //   "v"  -> uint(env.v)
    //   "ctr"-> uint(env.ctr)        (always major-type 0)
    //   "ct" -> byte string(env.ct)  (major-type 2)
    const parts: Uint8Array[] = [];
    parts.push(new Uint8Array([0xa3]));
    parts.push(cborTextString('v'));
    parts.push(cborUint(BigInt(env.v)));
    parts.push(cborTextString('ctr'));
    parts.push(cborUint(env.ctr));
    parts.push(cborTextString('ct'));
    parts.push(cborByteString(env.ct));
    return concat(parts);
}

export function decodeSealed(buf: Uint8Array): SealedEnvelope {
    let off = 0;
    if (buf[off] !== 0xa3) throw new Error('CBOR: expected map(3)');
    off += 1;
    const out: Partial<SealedEnvelope> = {};
    for (let i = 0; i < 3; i++) {
        const [key, kOff] = readTextString(buf, off);
        off = kOff;
        if (key === 'v') {
            const [n, vOff] = readUint(buf, off);
            out.v = Number(n);
            off = vOff;
        } else if (key === 'ctr') {
            const [n, vOff] = readUint(buf, off);
            out.ctr = n;
            off = vOff;
        } else if (key === 'ct') {
            const [b, vOff] = readByteString(buf, off);
            out.ct = b;
            off = vOff;
        } else {
            throw new Error(`CBOR: unexpected key ${key}`);
        }
    }
    if (out.v == null || out.ctr == null || out.ct == null) throw new Error('CBOR: incomplete envelope');
    return out as SealedEnvelope;
}

export function cborUint(n: bigint): Uint8Array {
    if (n < 0n) throw new Error('cborUint: negative');
    if (n < 24n) return new Uint8Array([Number(n)]);
    if (n < 256n) return new Uint8Array([0x18, Number(n)]);
    if (n < 65536n) {
        const b = new Uint8Array(3);
        b[0] = 0x19;
        new DataView(b.buffer).setUint16(1, Number(n), false);
        return b;
    }
    if (n < 4294967296n) {
        const b = new Uint8Array(5);
        b[0] = 0x1a;
        new DataView(b.buffer).setUint32(1, Number(n), false);
        return b;
    }
    const b = new Uint8Array(9);
    b[0] = 0x1b;
    new DataView(b.buffer).setBigUint64(1, n, false);
    return b;
}

export function cborHeader(majorType: number, n: bigint): Uint8Array {
    const u = cborUint(n);
    u[0] = (majorType << 5) | (u[0] & 0x1f);
    return u;
}

export function cborTextString(s: string): Uint8Array {
    const enc = new TextEncoder().encode(s);
    return concat([cborHeader(3, BigInt(enc.byteLength)), enc]);
}

export function cborByteString(b: Uint8Array): Uint8Array {
    return concat([cborHeader(2, BigInt(b.byteLength)), b]);
}

export function readUint(buf: Uint8Array, off: number, majorType = 0): [bigint, number] {
    const major = buf[off] >> 5;
    if (major !== majorType) throw new Error(`CBOR: expected major=${majorType}, got major=${major}`);
    return readArgument(buf, off);
}

export function readTextString(buf: Uint8Array, off: number): [string, number] {
    const major = buf[off] >> 5;
    if (major !== 3) throw new Error(`CBOR: expected text, got major=${major}`);
    const [len, o] = readArgument(buf, off);
    const n = Number(len);
    return [new TextDecoder().decode(buf.subarray(o, o + n)), o + n];
}

export function readByteString(buf: Uint8Array, off: number): [Uint8Array, number] {
    const major = buf[off] >> 5;
    if (major !== 2) throw new Error(`CBOR: expected bytes, got major=${major}`);
    const [len, o] = readArgument(buf, off);
    const n = Number(len);
    return [buf.subarray(o, o + n), o + n];
}

export function readArgument(buf: Uint8Array, off: number): [bigint, number] {
    const ai = buf[off] & 0x1f;
    if (ai < 24) return [BigInt(ai), off + 1];
    if (ai === 24) return [BigInt(buf[off + 1]), off + 2];
    if (ai === 25) {
        return [BigInt(new DataView(buf.buffer, buf.byteOffset + off + 1, 2).getUint16(0, false)), off + 3];
    }
    if (ai === 26) {
        return [BigInt(new DataView(buf.buffer, buf.byteOffset + off + 1, 4).getUint32(0, false)), off + 5];
    }
    if (ai === 27) {
        return [new DataView(buf.buffer, buf.byteOffset + off + 1, 8).getBigUint64(0, false), off + 9];
    }
    throw new Error(`CBOR: indefinite-length not supported (ai=${ai})`);
}

export function concat(parts: Uint8Array<ArrayBufferLike>[]): Uint8Array {
    let total = 0;
    for (const p of parts) total += p.byteLength;
    const out = new Uint8Array(total);
    let o = 0;
    for (const p of parts) {
        out.set(p, o);
        o += p.byteLength;
    }
    return out;
}

export function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
    if (a.byteLength !== b.byteLength) return false;
    let diff = 0;
    for (let i = 0; i < a.byteLength; i++) diff |= a[i] ^ b[i];
    return diff === 0;
}

export function base64UrlEncode(b: Uint8Array): string {
    let s = '';
    for (let i = 0; i < b.byteLength; i++) s += String.fromCharCode(b[i]);
    return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function base64UrlDecode(s: string): Uint8Array {
    const norm = s.replace(/-/g, '+').replace(/_/g, '/');
    const pad = norm.length % 4 === 0 ? '' : '='.repeat(4 - (norm.length % 4));
    const raw = atob(norm + pad);
    const out = new Uint8Array(raw.length);
    for (let i = 0; i < raw.length; i++) out[i] = raw.charCodeAt(i);
    return out;
}
