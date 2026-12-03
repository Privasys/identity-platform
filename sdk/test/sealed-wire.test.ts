// Wire version 2 against the vectors of the enclave relay, which wrote
// vectors/wirev2.json (sessionrelay/testdata). Runs under `node --test`.

import { test } from 'node:test';
import assert from 'node:assert/strict';

import * as wire from '../src/sealed-wire';
import vectors from './vectors/wirev2.json';

const hex = (s: string) => new Uint8Array(Buffer.from(s, 'hex'));
const toHex = (b: Uint8Array) => Buffer.from(b).toString('hex');
const text = (s: string) => new TextEncoder().encode(s);

const ikm = () => crypto.subtle.importKey('raw', hex(vectors.shared_secret), 'HKDF', false, ['deriveBits', 'deriveKey']);
const sid = vectors.session_id;

async function keysByName(): Promise<Record<string, CryptoKey>> {
    const k = await wire.WireKeys.derive(await ikm(), hex(vectors.session_id_raw), hex(vectors.voucher_payload));
    const s = await k.stream(vectors.stream);
    return { c2s: k.c2s, s2c: k.s2c, ws_c2s: s.c2s, ws_s2c: s.s2c };
}

const streamOfBytes = (bytes: Uint8Array, step: number) => new ReadableStream<Uint8Array>({
    start(c) {
        for (let i = 0; i < bytes.byteLength; i += step) c.enqueue(bytes.slice(i, i + step));
        c.close();
    },
}).getReader();

test('every sealed vector is reproduced, and opens', async () => {
    const keys = await keysByName();
    assert.ok(vectors.sealed.length >= 9);
    for (const v of vectors.sealed) {
        assert.equal(toHex(await wire.seal(keys[v.key], BigInt(v.ctr), hex(v.plaintext), v.aad)), v.envelope, v.name);
        const opened = await wire.open(keys[v.key], hex(v.envelope), v.aad);
        assert.equal(toHex(opened.plaintext), v.plaintext, v.name);
        assert.equal(opened.ctr, BigInt(v.ctr), v.name);
    }
});

test('the SDK writes the plaintexts of the vectors', () => {
    const plaintext = (name: string) => vectors.sealed.find((v) => v.name === name)!.plaintext;
    const get = wire.targetOf('h.test', '/healthz');
    assert.equal(toHex(wire.encodeRequest('GET', get.target, wire.requestHeaders(undefined, false), new Uint8Array(0))), plaintext('request_get_without_body'));
    const encoded = wire.targetOf('h.test', '//a%2Fb/%c3%a9/a|b');
    assert.equal(toHex(wire.encodeRequest('DELETE', encoded.target, [], new Uint8Array(0))), plaintext('request_percent_encoded_path'));
    const resend = vectors.sealed.find((v) => v.name === 'request_resend')!;
    assert.equal(toHex(wire.encodeRequest('POST', '/v1/chat/completions', [], text('{}'), { sessionId: new Uint8Array(16).fill(0xb7), ctr: 1000n })), resend.plaintext);
    assert.throws(() => wire.encodeRequest('GET', '/', [], new Uint8Array(0), { sessionId: new Uint8Array(15), ctr: 0n }), /session id/);
    const ws = wire.targetOf('h.test', '/ws?room=1');
    assert.equal(ws.path, '/ws', 'the query stays inside');
    assert.equal(toHex(wire.encodeSocketOpen(ws.target, wire.requestHeaders({ Authorization: 'Bearer kat-token' }, false))), plaintext('ws_open'));
});

test('the AADs are those of the vectors', () => {
    const aadOf = (name: string) => vectors.sealed.find((v) => v.name === name)!.aad;
    assert.equal(wire.aad.request('/healthz', sid), aadOf('request_get_without_body'));
    assert.equal(wire.aad.response('/v1/chat/completions', sid, 1n), aadOf('response_relay_error_431'));
    assert.equal(wire.aad.ws('/ws', sid, vectors.stream), aadOf('ws_open'));
});

test('a caller\'s path becomes what the gateway passes on unchanged', () => {
    for (const v of vectors.caller_paths) {
        const got = wire.targetOf('h.test', `${v.caller}?q=a|b`);
        assert.deepEqual(got, { path: v.sent, target: `${v.sent}?q=a|b` }, v.caller);
    }
    assert.deepEqual(wire.targetOf('h.test', '/a/../b?x=1#frag'), { path: '/b', target: '/b?x=1' });
    assert.throws(() => wire.targetOf('h.test', 'https://evil.test/'), TypeError);
});

test('a stream is accepted only whole and in order', async () => {
    const { s2c } = await keysByName();
    for (const v of vectors.streams) {
        for (const step of [1, 7, 1 << 20]) {
            const read = async (): Promise<string> => {
                const s = await wire.openStream(s2c, streamOfBytes(hex(v.bytes), step), v.path, sid, BigInt(v.request_ctr));
                assert.equal(s.status, 200);
                let out = '';
                for await (const c of s.chunks) out += Buffer.from(c).toString();
                return out;
            };
            if (v.valid) assert.ok((await read()).length > 0, v.name);
            else await assert.rejects(read(), undefined, v.name);
        }
    }
    const whole = vectors.streams.find((v) => v.valid)!;
    await assert.rejects(
        wire.openStream(s2c, streamOfBytes(hex(whole.bytes), 64), whole.path, sid, BigInt(whole.request_ctr) + 1n),
        undefined, 'the stream of another request',
    );
});

test('an envelope for another request, session or version, or in another encoding, is refused', async () => {
    const keys = await keysByName();
    for (const v of vectors.refused_envelopes) {
        await assert.rejects(wire.open(keys[v.key], hex(v.envelope), v.aad), undefined, v.name);
    }
});

test('a session id of another length is refused', async () => {
    for (const raw of vectors.refused_session_ids_raw) {
        await assert.rejects(wire.WireKeys.derive(await ikm(), hex(raw), hex(vectors.voucher_payload)), /session id/);
    }
    await assert.rejects(wire.WireKeys.derive(await ikm(), hex(vectors.session_id_raw), new Uint8Array(0)), /voucher/);
});

test('the SDK refuses the header names and values the relay refuses', () => {
    // The names Headers itself accepts; x-privasys-* is the relay's to judge.
    const refused: [string, string][] = [
        ['x_app', '1'], ['cookie', 'a=b'], ['x-forwarded-for', '192.0.2.1'], ['host', 'h'], ['origin', 'https://a.test'],
        ['sec-fetch-site', 'none'], ['proxy-authorization', 'x'], ['accept-encoding', 'gzip'], ['via', 'x'],
        ['authorization', 'privasysSession abc'], ['authorization', 'PrivasysSession'], ['x-app', 'é'],
    ];
    for (const [name, value] of refused) assert.throws(() => wire.requestHeaders([[name, value]], false), TypeError, name);
    assert.throws(() => wire.requestHeaders(Array.from({ length: 101 }, (_, i): [string, string] => [`x-a${i}`, '1']), false), /too large/);
    assert.throws(() => wire.requestHeaders({ 'x-a': 'a'.repeat(65 * 1024) }, false), /too large/);

    const ok = wire.requestHeaders([['Authorization', 'Bearer t'], ['X-App', '1'], ['x-app', '2'], ['X-Privasys-Tools', 'a']], true);
    assert.deepEqual(Object.fromEntries(ok), {
        'authorization': 'Bearer t', 'x-app': '1, 2', 'x-privasys-tools': 'a', 'content-type': 'application/json',
    }, 'a repeated name is joined, and a body without a content type is JSON');
    assert.deepEqual(wire.requestHeaders({ 'Content-Type': 'text/csv' }, true), [['content-type', 'text/csv']]);
});

test('a response is decoded from its one encoding only', async () => {
    const { s2c } = await keysByName();
    const v = vectors.sealed.find((x) => x.name === 'response_single')!;
    const r = await wire.openResponse(s2c, hex(v.envelope), '/v1/chat/completions', sid, 0n);
    assert.equal(r.status, 201);
    assert.equal(r.headers.get('content-type'), 'application/json');
    assert.match(r.headers.get('link') ?? '', /<\/a>, /, 'a repeated name keeps both values');

    const replay = vectors.sealed.find((x) => x.name === 'response_relay_error_409_replay')!;
    const refused = await wire.openResponse(s2c, hex(replay.envelope), '/v1/chat/completions', sid, 0n);
    assert.deepEqual([refused.status, refused.headers.get(wire.REFUSED_HEADER)], [409, 'replay']);

    const good = hex('a30118c802818261786161034162'); // {1: 200, 2: [["x","a"]], 3: "b"}
    const variants: [string, string][] = [
        ['a trailing byte', 'a30118c80281826178616103416200'],
        ['a long integer', 'a3011900c802818261786161034162'],
        ['no body', 'a20118c8028182617861 61'.replace(' ', '')],
        ['keys out of order', 'a30281826178616101 18c8034162'.replace(' ', '')],
        ['a header of three', 'a30118c802818361786161616103 4162'.replace(' ', '')],
        ['a long length', 'a30118c80281827801786161034162'],
        ['a cut body', 'a30118c8028182617861610345 62'.replace(' ', '')],
        ['a huge count', 'a30118c8029bffffffffffffffff'],
    ];
    const answer = (pt: Uint8Array) => wire.seal(s2c, 9n, pt, wire.aad.response('/x', sid, 4n));
    const open = async (pt: Uint8Array) => wire.openResponse(s2c, await answer(pt), '/x', sid, 4n);
    assert.equal(Buffer.from((await open(good)).body).toString(), 'b');
    for (const [name, bytes] of variants) await assert.rejects(open(hex(bytes)), undefined, name);
    await assert.rejects(open(text('{"status":200}')), undefined, 'not CBOR');
});
