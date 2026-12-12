// Voucher v2 (sealed-sessions-wire-v3.md §4) against a payload written by the
// CBOR encoder privasys.id checks against (vectors/voucherv2.json). Runs under
// `node --test`.

import { test } from 'node:test';
import assert from 'node:assert/strict';

import {
    ALG_ES256_P256, ALG_ML_DSA_65, encodeVoucherV2, keyOf, parseVoucherV2, parseVoucherV2Envelope,
    type VoucherV2,
} from '../src/voucher-v2';
import { base64UrlEncode, concat } from '../src/sealed-encoding';
import vector from './vectors/voucherv2.json';

const hex = (s: string) => new Uint8Array(Buffer.from(s, 'hex'));
const toHex = (b: Uint8Array) => Buffer.from(b).toString('hex');
const sha256 = async (b: Uint8Array) => new Uint8Array(await crypto.subtle.digest('SHA-256', b as BufferSource));
const payload = () => hex(vector.payload);

test('the vector parses to what it states, and encodes back byte for byte', async () => {
    const p = parseVoucherV2(payload());
    assert.equal(p.v, 2);
    assert.equal(p.sub, vector.sub);
    assert.equal(p.sid, vector.sid);
    assert.equal(p.notBefore, BigInt(vector.not_before));
    assert.equal(p.notAfter, BigInt(vector.not_after));
    assert.equal(p.wireMin, 3);
    assert.equal(toHex(keyOf(p.enclaveKeys, ALG_ES256_P256)!), vector.enclave_ec);
    assert.equal(toHex(await sha256(keyOf(p.enclaveKeys, ALG_ML_DSA_65)!)), vector.enclave_pq_sha256);
    assert.equal(toHex(keyOf(p.holderKeys, ALG_ES256_P256)!), vector.holder_ec);
    assert.equal(toHex(encodeVoucherV2(p)), vector.payload);
});

// Each change makes a voucher this frame must not use.
const refusedChanges: Record<string, (p: VoucherV2) => void> = {
    'version 1': (p) => { (p as { v: number }).v = 1; },
    'wire_min 2': (p) => { p.wireMin = 2; },
    'wire_min 4': (p) => { p.wireMin = 4; },
    'a 31-byte workload digest': (p) => { p.workloadDigest = p.workloadDigest.slice(1); },
    'a 33-byte measurement': (p) => { p.encMeas = concat([p.encMeas, new Uint8Array(1)]); },
    'an empty quote hash': (p) => { p.quoteHash = new Uint8Array(0); },
    'not_after before not_before': (p) => { p.notAfter = p.notBefore - 1n; },
    'no ML-DSA enclave key': (p) => { p.enclaveKeys = p.enclaveKeys.slice(0, 1); },
    'no P-256 enclave key': (p) => { p.enclaveKeys = p.enclaveKeys.slice(1); },
    'no enclave keys': (p) => { p.enclaveKeys = []; },
    'enclave keys out of order': (p) => { p.enclaveKeys = [p.enclaveKeys[1], p.enclaveKeys[0]]; },
    'an enclave key twice': (p) => { p.enclaveKeys = [p.enclaveKeys[0], p.enclaveKeys[0], p.enclaveKeys[1]]; },
    'an unknown enclave algorithm': (p) => { p.enclaveKeys = [...p.enclaveKeys, { alg: 'X-UNKNOWN', pub: new Uint8Array(32) }]; },
    'five enclave keys': (p) => {
        p.enclaveKeys = ['A', 'B', 'C'].map((alg) => ({ alg, pub: new Uint8Array(1) })).concat(p.enclaveKeys);
    },
    'a compressed P-256 key': (p) => { p.enclaveKeys[0] = { alg: ALG_ES256_P256, pub: concat([new Uint8Array([0x02]), p.enclaveKeys[0].pub.slice(1, 33)]) }; },
    'a P-256 key without its 0x04': (p) => { p.enclaveKeys[0].pub[0] = 0x05; },
    'a short ML-DSA key': (p) => { p.enclaveKeys[1] = { alg: ALG_ML_DSA_65, pub: p.enclaveKeys[1].pub.slice(1) }; },
    'no holder keys': (p) => { p.holderKeys = []; },
    'no holder passkey': (p) => { p.holderKeys = [{ alg: ALG_ML_DSA_65, pub: new Uint8Array(1952) }]; },
};

for (const [name, change] of Object.entries(refusedChanges)) {
    test(`a voucher v2 with ${name} is refused`, () => {
        const p = parseVoucherV2(payload());
        change(p);
        assert.throws(() => parseVoucherV2(encodeVoucherV2(p)));
    });
}

test('a holder ML-DSA key beside the passkey is read (privasys.id is the one that gates it)', () => {
    const p = parseVoucherV2(payload());
    p.holderKeys = [p.holderKeys[0], { alg: ALG_ML_DSA_65, pub: new Uint8Array(1952) }];
    assert.equal(parseVoucherV2(encodeVoucherV2(p)).holderKeys.length, 2);
});

test('any other encoding of the same voucher is refused', () => {
    const b = payload();
    // map(11) written with a one-byte length.
    assert.throws(() => parseVoucherV2(concat([new Uint8Array([0xb8, 0x0b]), b.subarray(1)])));
    // v written as a one-byte integer: 0x18 0x02 for 0x02.
    assert.equal(b[2], 0x02);
    assert.throws(() => parseVoucherV2(concat([b.subarray(0, 2), new Uint8Array([0x18, 0x02]), b.subarray(3)])));
    // An indefinite-length map.
    assert.throws(() => parseVoucherV2(concat([new Uint8Array([0xbf]), b.subarray(1), new Uint8Array([0xff])])));
    // A tag in front of the payload.
    assert.throws(() => parseVoucherV2(concat([new Uint8Array([0xd8, 0x18]), b])));
    // A trailing byte.
    assert.throws(() => parseVoucherV2(concat([b, new Uint8Array([0x00])])));
});

test('every truncation is refused', () => {
    const b = payload();
    for (let n = 0; n < b.byteLength; n++) assert.throws(() => parseVoucherV2(b.subarray(0, n)), `length ${n}`);
});

test('keys out of order, missing or unknown are refused', () => {
    const b = payload();
    // The first key: 0x01 → 0x06 (the v1 enc_pub key), 0x0a (hw_pub), 0x0e (unknown).
    for (const k of [0x00, 0x06, 0x0a, 0x0e]) {
        const c = b.slice();
        c[1] = k;
        assert.throws(() => parseVoucherV2(c), `key ${k}`);
    }
    // A map of 10 keys or 12.
    for (const h of [0xaa, 0xac]) {
        const c = b.slice();
        c[0] = h;
        assert.throws(() => parseVoucherV2(c));
    }
});

test('a subject that is not UTF-8 is refused', () => {
    const p = parseVoucherV2(payload());
    p.sub = 'ab';
    const b = encodeVoucherV2(p);
    const i = b.indexOf(0x61); // 'a' of the subject, after key 2.
    b[i] = 0xff;
    assert.throws(() => parseVoucherV2(b));
});

const envelope = (extra: Record<string, unknown> = {}) => ({
    v: 2,
    payload: base64UrlEncode(payload()),
    holder_sigs: [{ alg: ALG_ES256_P256, kid: 'k', sig: 'c2ln' }],
    idp_sigs: [{ alg: ALG_ES256_P256, kid: 'k', sig: 'c2ln' }],
    bind: 'a.b.c',
    ...extra,
});

test('the envelope privasys.id serves is read with its voucher', () => {
    const { voucher, payload: raw } = parseVoucherV2Envelope(envelope());
    assert.equal(voucher.sid, vector.sid);
    assert.equal(toHex(raw), vector.payload);
});

test('a malformed envelope is refused', () => {
    const bad: Record<string, unknown>[] = [
        { v: 1 },
        { payload: '' },
        { payload: 42 },
        { holder_sigs: [] },
        { idp_sigs: [] },
        { holder_sigs: 'x' },
        { holder_sigs: [{ alg: ALG_ES256_P256, kid: 'k' }] },
        { holder_sigs: [{ alg: ALG_ML_DSA_65, kid: 'k', sig: 'c2ln' }] },
        { holder_sigs: [{ alg: ALG_ES256_P256, kid: 'k', sig: 'c2ln' }, { alg: ALG_ML_DSA_65, kid: 'k', sig: 'c2ln' }] },
        { bind: 7 },
    ];
    for (const b of bad) assert.throws(() => parseVoucherV2Envelope(envelope(b)), JSON.stringify(b));
    assert.throws(() => parseVoucherV2Envelope(null));
    assert.throws(() => parseVoucherV2Envelope('x'));
});
