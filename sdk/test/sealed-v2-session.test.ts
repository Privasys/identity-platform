// Whole sessions on wire version 2, against an enclave written here with
// node:crypto and none of the SDK's encoding. Runs under `node --test`.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createCipheriv, createDecipheriv, createECDH, createHash, hkdfSync, randomBytes } from 'node:crypto';

import { RequestRefusedError } from '../src/client/types';
import { PrivasysSession, type EncAuthEnvelope } from '../src/enclave-session';

const b64u = (b: Uint8Array) => Buffer.from(b).toString('base64url');

// ── A minimal CBOR of its own ──
const head = (major: number, n: number): Buffer => n < 24 ? Buffer.from([major << 5 | n])
    : n < 256 ? Buffer.from([major << 5 | 24, n])
    : n < 65536 ? Buffer.from([major << 5 | 25, n >> 8, n & 255])
    : Buffer.from([major << 5 | 26, n >>> 24, n >> 16 & 255, n >> 8 & 255, n & 255]);
const tstr = (s: string) => Buffer.concat([head(3, Buffer.byteLength(s)), Buffer.from(s)]);
const bstr = (b: Buffer) => Buffer.concat([head(2, b.length), b]);
const pairs = (h: [string, string][]) => Buffer.concat([head(4, h.length), ...h.flatMap(([n, v]) => [Buffer.from([0x82]), tstr(n), tstr(v)])]);
function decode(buf: Buffer): unknown {
    let o = 0;
    const item = (): unknown => {
        const major = buf[o] >> 5;
        const ai = buf[o++] & 31;
        let n = ai;
        if (ai >= 24) { const len = 1 << (ai - 24); n = Number('0x' + buf.subarray(o, o + len).toString('hex')); o += len; }
        if (major === 0) return n;
        if (major === 2 || major === 3) { const b = buf.subarray(o, o += n); return major === 2 ? Buffer.from(b) : b.toString(); }
        if (major === 4) return Array.from({ length: n }, item);
        if (major === 5) return Object.fromEntries(Array.from({ length: n }, () => [String(item()), item()]));
        throw new Error('cbor');
    };
    const v = item();
    assert.equal(o, buf.length, 'no trailing bytes');
    return v;
}

interface Outer { url: string; init: RequestInit; headers: Record<string, string> }
interface Inner { method: string; target: string; headers: Record<string, string>; body: string; replaces?: [string, number] }
interface Answer { status: number; headers?: [string, string][]; body?: string; chunks?: string[] }

let enclaves = 0;

/** An enclave app behind the relay, and the voucher its wallet signed. */
class Enclave {
    /** A host of its own: the SDK remembers which hosts have offered version 2. */
    readonly host = `app${++enclaves}.example.test`;
    readonly ecdh = createECDH('prime256v1');
    readonly voucher: EncAuthEnvelope;
    readonly outer: Outer[] = [];
    readonly inner: Inner[] = [];
    bootstraps = 0;
    offer: unknown = [1, 2];
    /** Keys from another voucher than the one sent, as after a swap. */
    otherVoucher = false;
    forget = false;
    tamper: (r: Response) => Promise<Response> = async (r) => r;
    sid = '';
    private salt = Buffer.alloc(0);
    private shared = Buffer.alloc(0);
    private s2c = 0;

    constructor(readonly answer: (r: Inner) => Answer) {
        const pub = this.ecdh.generateKeys();
        this.voucher = { v: 1, hw_sig: '', idp_sig: '', payload: b64u(Buffer.concat([Buffer.from([0xaa]),
            ...Array.from({ length: 10 }, (_, k) => k === 6 ? Buffer.concat([Buffer.from([6, 0x58, 65]), pub]) : Buffer.from([k, 0]))])) };
    }

    key(info: string): Buffer {
        return Buffer.from(hkdfSync('sha256', this.shared, this.salt, `privasys-session/v2/${info}`, 32));
    }

    /** The relay's acknowledgement of the stream open on /ws. */
    ack(sid: string, stream: string, v2: boolean): Buffer {
        if (v2) return this.seal(this.key(`ws-s2c/${stream}`), 0, Buffer.from('ack'), `privasys-sealed/v2:ws:/ws:${sid}:${stream}`);
        const v1 = (info: string, n: number) => Buffer.from(hkdfSync('sha256', this.shared, Buffer.from(sid, 'base64url'), info, n));
        const c = createCipheriv('aes-256-gcm', v1('privasys-session/v1', 32), Buffer.concat([v1(`privasys-dir/ws-s2c/${stream}`, 4), Buffer.alloc(8)]))
            .setAAD(Buffer.from(`WS:/ws:${sid}:${stream}`));
        const ct = Buffer.concat([c.update('ack'), c.final(), c.getAuthTag()]);
        return Buffer.concat([Buffer.from([0xa3]), tstr('v'), head(0, 1), tstr('ctr'), head(0, 0), tstr('ct'), bstr(ct)]);
    }

    seal(key: Buffer, ctr: number, pt: Buffer, aad: string): Buffer {
        const nonce = Buffer.alloc(12);
        nonce.writeUInt32BE(ctr, 8);
        const c = createCipheriv('aes-256-gcm', key, nonce).setAAD(Buffer.from(aad));
        const ct = Buffer.concat([c.update(pt), c.final(), c.getAuthTag()]);
        return Buffer.concat([Buffer.from([0xa3]), tstr('v'), head(0, 2), tstr('ctr'), head(0, ctr), tstr('ct'), bstr(ct)]);
    }

    open(key: Buffer, envelope: Buffer, aad: string): { ctr: number; pt: Buffer } {
        const env = decode(envelope) as { v: number; ctr: number; ct: Buffer };
        assert.equal(env.v, 2);
        const nonce = Buffer.alloc(12);
        nonce.writeUInt32BE(env.ctr, 8);
        const d = createDecipheriv('aes-256-gcm', key, nonce).setAAD(Buffer.from(aad)).setAuthTag(env.ct.subarray(-16));
        return { ctr: env.ctr, pt: Buffer.concat([d.update(env.ct.subarray(0, -16)), d.final()]) };
    }

    readonly fetch: typeof fetch = async (input, init = {}) => {
        const url = String(input);
        if (url.endsWith('/__privasys/session-bootstrap')) {
            this.bootstraps++;
            this.forget = false;
            this.s2c = 0;
            const { sdk_pub } = JSON.parse(String(init.body)) as { sdk_pub: string };
            const id = randomBytes(16);
            this.sid = b64u(id);
            this.shared = this.ecdh.computeSecret(Buffer.from(sdk_pub, 'base64url'));
            const payload = this.otherVoucher ? Buffer.from('another') : Buffer.from(this.voucher.payload, 'base64url');
            this.salt = Buffer.concat([id, createHash('sha256').update(payload).digest()]);
            return Response.json({ session_id: this.sid, enc_pub: b64u(this.ecdh.getPublicKey()), sub: 'holder', wire: this.offer });
        }
        this.outer.push({ url, init, headers: Object.fromEntries(new Headers(init.headers)) });
        if (this.forget) return new Response('unknown or expired session', { status: 401 });
        const raw = url.slice(url.indexOf('/', 8));
        let req: { ctr: number; pt: Buffer };
        try {
            req = this.open(this.key('c2s'), Buffer.from(init.body as Uint8Array), `privasys-sealed/v2:req:${raw}:${this.sid}`);
        } catch {
            return new Response('aead open', { status: 401 });
        }
        const m = decode(req.pt) as { 1: string; 2: string; 3: [string, string][]; 4: Buffer; 5?: [Buffer, number] };
        const inner: Inner = { method: m[1], target: m[2], headers: Object.fromEntries(m[3]), body: m[4].toString() };
        if (m[5]) inner.replaces = [b64u(m[5][0]), m[5][1]];
        assert.equal(inner.target.split('?')[0], raw, 'the sealed path is the outer one');
        this.inner.push(inner);
        const a = this.answer(inner);
        const at = `${raw}:${this.sid}:${req.ctr}`;
        const key = this.key('s2c');
        const begin = [head(0, 1), head(0, a.status), head(0, 2), pairs(a.headers ?? [])];
        if (!a.chunks) {
            const pt = Buffer.concat([Buffer.from([0xa3]), ...begin, head(0, 3), bstr(Buffer.from(a.body ?? ''))]);
            return this.tamper(new Response(this.seal(key, this.s2c++, pt, `privasys-sealed/v2:res:${at}`), {
                headers: { 'Content-Type': 'application/privasys-sealed+cbor', 'X-Privasys-Inner-Status': '500' },
            }));
        }
        const frames = [
            this.seal(key, this.s2c++, Buffer.concat([Buffer.from([0xa2]), ...begin]), `privasys-sealed/v2:frame:${at}:0`),
            ...a.chunks.map((c, i) => this.seal(key, this.s2c++, Buffer.from(c), `privasys-sealed/v2:frame:${at}:${i + 1}`)),
            this.seal(key, this.s2c++, Buffer.alloc(0), `privasys-sealed/v2:end:${at}:${a.chunks.length + 1}`),
        ];
        const prefixed = frames.map((f) => { const l = Buffer.alloc(4); l.writeUInt32BE(f.length); return Buffer.concat([l, f]); });
        return this.tamper(new Response(Buffer.concat([...prefixed, Buffer.alloc(4)]), {
            headers: { 'Content-Type': 'application/privasys-sealed-stream+cbor' },
        }));
    };

    async session(): Promise<PrivasysSession> {
        const r = await PrivasysSession.resume({ host: this.host, getEncAuth: async () => this.voucher, fetchImpl: this.fetch });
        assert.ok('session' in r, 'error' in r ? r.error : '');
        return r.session;
    }
}

const textOf = async (s: ReadableStream<Uint8Array>) => Buffer.from(await new Response(s).arrayBuffer()).toString();

test('the gateway sees a POST to the path and the transport headers, and nothing of the caller', async () => {
    const enclave = new Enclave(() => ({ status: 200, body: 'ok' }));
    const s = await enclave.session();
    await s.request('PATCH', '/rpc/configure?secret=query', { a: 1 }, {
        headers: { 'Authorization': 'Bearer owner-token', 'X-App-Auth': 'app-token', 'X-Custom': 'v' },
    });
    await s.request('GET', '/items?id=1');

    for (const o of enclave.outer) {
        assert.equal(o.init.method, 'POST');
        assert.deepEqual(o.headers, {
            'authorization': `PrivasysSession ${enclave.sid}`, 'content-type': 'application/privasys-sealed+cbor',
        });
        assert.doesNotMatch(JSON.stringify([o.url, o.headers]) + Buffer.from(o.init.body as Uint8Array).toString('latin1'),
            /secret|owner-token|app-token|custom|PATCH|GET|id=1/i);
    }
    assert.deepEqual(enclave.inner[0], {
        method: 'PATCH', target: '/rpc/configure?secret=query', body: '{"a":1}',
        headers: { 'authorization': 'Bearer owner-token', 'x-app-auth': 'app-token', 'x-custom': 'v', 'content-type': 'application/json' },
    }, 'the app gets all of it');
    assert.deepEqual(enclave.inner[1], { method: 'GET', target: '/items?id=1', headers: {}, body: '' });
});

test('the status and the headers are the sealed ones', async () => {
    const enclave = new Enclave(() => ({ status: 409, headers: [['x-app', 'é'], ['x-two', 'a'], ['x-two', 'b']], body: 'taken' }));
    const s = await enclave.session();
    const r = await s.request('POST', '/x', {});
    assert.deepEqual([r.status, r.sealed, Buffer.from(r.body).toString()], [409, true, 'taken']);
    assert.equal(r.headers.get('x-two'), 'a, b');
    assert.equal(Buffer.from(r.headers.get('x-app')!, 'latin1').toString(), 'é', 'text beyond ASCII comes as its bytes, as fetch gives it');
    assert.equal(r.headers.get('x-privasys-inner-status'), null, 'and nothing of the outer headers');
    assert.equal(await textOf((await s.stream('POST', '/x', {})).body), 'taken', 'stream() takes a single answer');
});

test('a sealed 401 is the app\'s: it starts no rebind', async () => {
    const enclave = new Enclave(() => ({ status: 401, body: 'sign in' }));
    const s = await enclave.session();
    const r = await s.request('GET', '/me');
    assert.deepEqual([r.status, r.sealed, enclave.bootstraps], [401, true, 1]);
});

test('a stream gives its chunks one by one, and request() gathers them', async () => {
    const enclave = new Enclave(() => ({ status: 201, headers: [['content-type', 'text/event-stream']], chunks: ['one', 'two', 'three'] }));
    const s = await enclave.session();
    const r = await s.stream('POST', '/events', {});
    assert.deepEqual([r.status, r.headers.get('content-type')], [201, 'text/event-stream']);
    const got: string[] = [];
    const reader = r.body.getReader();
    for (let c = await reader.read(); !c.done; c = await reader.read()) got.push(Buffer.from(c.value).toString());
    assert.deepEqual(got, ['one', 'two', 'three']);
    assert.equal(Buffer.from((await s.request('POST', '/events', {})).body).toString(), 'onetwothree');
});

test('a stream cut short, even with a terminator, is an error', async () => {
    const enclave = new Enclave(() => ({ status: 200, chunks: ['one', 'two'] }));
    const s = await enclave.session();
    const dropFrames = (n: number) => async (r: Response) => {
        const bytes = Buffer.from(await r.arrayBuffer());
        const frames: Buffer[] = [];
        for (let o = 0; o < bytes.length - 4;) { const l = 4 + bytes.readUInt32BE(o); frames.push(bytes.subarray(o, o += l)); }
        return new Response(Buffer.concat([...frames.slice(0, frames.length - n), Buffer.alloc(4)]), { headers: r.headers });
    };
    for (const n of [1, 2, 3]) {
        enclave.tamper = dropFrames(n);
        await assert.rejects(s.stream('GET', '/x').then((r) => textOf(r.body)), undefined, `${n} frames dropped`);
        await assert.rejects(s.request('GET', '/x'), undefined, `${n} frames dropped`);
    }
});

test('a stream that fails gives its connection back', async () => {
    const enclave = new Enclave(() => ({ status: 200, chunks: ['one', 'two'] }));
    const s = await enclave.session();
    let cancelled = false;
    enclave.tamper = async (r) => {
        const bytes = new Uint8Array(await r.arrayBuffer());
        bytes[bytes.byteLength - 10] ^= 1; // in the end frame, and the server keeps the connection open
        return new Response(new ReadableStream<Uint8Array>({
            start: (c) => { c.enqueue(bytes); },
            cancel: () => { cancelled = true; },
        }), { headers: r.headers });
    };
    await assert.rejects(s.stream('GET', '/x').then((r) => textOf(r.body)));
    await new Promise((r) => setTimeout(r, 5));
    assert.ok(cancelled);
});

test('the answer to one request is refused as the answer to another', async () => {
    const enclave = new Enclave((r) => ({ status: 200, body: r.target }));
    const s = await enclave.session();
    let first: Response | null = null;
    enclave.tamper = async (r) => {
        if (first) return first;
        first = r.clone() as Response;
        return r;
    };
    assert.equal(Buffer.from((await s.request('GET', '/items?id=1')).body).toString(), '/items?id=1');
    await assert.rejects(s.request('GET', '/items?id=2'));
});

test('a forgotten session is re-established, with new keys, and the request sent again', async () => {
    const enclave = new Enclave(() => ({ status: 200, body: 'ok' }));
    const s = await enclave.session();
    const before = enclave.sid;
    await s.request('GET', '/a');
    enclave.forget = true;
    const r = await s.request('POST', '/b', { n: 1 });
    assert.deepEqual([r.status, r.sealed, enclave.bootstraps], [200, true, 2]);
    assert.notEqual(s.sessionId, before);
    assert.equal(enclave.inner.length, 2, 'the app got the request once');
});

test('a resend names the first copy, and a first send names nothing', async () => {
    const enclave = new Enclave(() => ({ status: 200, body: 'ok' }));
    const s = await enclave.session();
    await s.request('GET', '/one');
    await s.request('GET', '/two');
    const old = enclave.sid;
    enclave.forget = true;
    await s.request('POST', '/write', { n: 1 });
    assert.equal(enclave.inner[1].replaces, undefined);
    assert.deepEqual(enclave.inner[2].replaces, [old, 2], 'the session and the counter it was first sent with');
    await s.stream('GET', '/next');
    assert.equal(enclave.inner[3].replaces, undefined);
    enclave.forget = true;
    await s.stream('POST', '/write', {});
    assert.equal(enclave.inner[4].replaces![1], 2, 'stream() too: /write and /next came before it');
});

test('a request first sent on version 1 is named when it is sent again on version 2', async () => {
    const enclave = new Enclave(() => ({ status: 200, body: 'ok' }));
    enclave.offer = [1];
    const s = await enclave.session();
    const old = enclave.sid;
    enclave.offer = [1, 2];
    enclave.forget = true;
    await s.request('POST', '/write', {});
    assert.deepEqual(enclave.inner[0].replaces, [old, 0]);
});

test('a request is sent again once, and its last answer is the caller\'s', async () => {
    const enclave = new Enclave(() => ({ status: 200 }));
    const s = await enclave.session();
    const fetchOnce = enclave.fetch;
    let sent = 0;
    (s as unknown as { fetchImpl: typeof fetch }).fetchImpl = async (u, init) => {
        if (String(u).endsWith('session-bootstrap')) return fetchOnce(u, init);
        sent++;
        return new Response('invented', { status: 401 });
    };
    const r = await s.request('POST', '/write', {});
    assert.deepEqual([r.status, r.sealed, sent], [401, false, 2]);
});

test('a request is not sent again five minutes after it was first sent, by either clock', async () => {
    for (const clock of [Date, performance] as { now(): number }[]) {
        const enclave = new Enclave(() => ({ status: 200 }));
        const s = await enclave.session();
        const real = clock.now;
        const fetchOnce = enclave.fetch;
        // The gateway holds back the bootstrap.
        (s as unknown as { fetchImpl: typeof fetch }).fetchImpl = async (u, init) => {
            const r = await fetchOnce(u, init);
            if (String(u).endsWith('session-bootstrap')) clock.now = () => real.call(clock) + 5 * 60_000 + 1;
            return r;
        };
        enclave.forget = true;
        try {
            await assert.rejects(s.request('POST', '/write', {}), (e) => e instanceof RequestRefusedError
                && e.code === 'resend-too-late' && e.ran === 'unknown');
        } finally {
            clock.now = real;
        }
        assert.equal(enclave.inner.length, 0, 'nothing reached the app');
        assert.equal((await s.request('GET', '/later')).status, 200, 'the session itself is back');
    }
});

test('the relay\'s own refusals are errors that say whether the app ran', async () => {
    const codes: [number, string, string][] = [
        [400, 'invalid', 'no'], [431, 'too-large', 'no'], [502, 'response-too-large', 'yes'],
        [409, 'replay', 'unknown'], [409, 'already-accepted', 'unknown'], [409, 'resend-unknown', 'unknown'],
        [400, 'resend-invalid', 'unknown'], [400, 'version', 'unknown'], [418, 'later', 'unknown'],
    ];
    for (const [status, code, ran] of codes) {
        const enclave = new Enclave(() => ({ status, headers: [['x-privasys-refused', code]], body: 'x' }));
        const s = await enclave.session();
        for (const call of [() => s.request('POST', '/x', {}), () => s.stream('POST', '/x', {})]) {
            await assert.rejects(call(), (e) => e instanceof RequestRefusedError && e.status === status && e.code === code && e.ran === ran, code);
        }
        assert.equal(enclave.bootstraps, 1, 'and start no rebind');
    }
});

test('a host that has offered version 2 is not reached on version 1 again', async () => {
    const enclave = new Enclave(() => ({ status: 200 }));
    const s = await enclave.session();
    enclave.offer = undefined;
    enclave.forget = true;
    await assert.rejects(s.request('POST', '/write', { token: 'secret' }), /no longer offers sealed sessions version 2/);
    assert.equal(enclave.outer.length, 1, 'nothing was sent on version 1');
    assert.deepEqual(await PrivasysSession.resume({ host: enclave.host, getEncAuth: async () => enclave.voucher, fetchImpl: enclave.fetch }), { error: 'downgraded', reason: undefined });
    enclave.offer = [1, 2];
    assert.equal((await s.request('GET', '/x')).status, 200, 'and comes back with version 2');
});

test('an enclave that accepted another voucher shares no keys with the SDK', async () => {
    const enclave = new Enclave(() => ({ status: 200, body: 'ok' }));
    enclave.otherVoucher = true;
    const s = await enclave.session();
    const r = await s.request('POST', '/x', { token: 'secret' });
    assert.deepEqual([r.status, r.sealed, r.body.byteLength], [401, false, 0]);
    assert.equal(enclave.inner.length, 0, 'the request never opened');
});

test('version 1 is used, and said, when the enclave does not offer 2', async () => {
    const warned: string[] = [];
    const warn = console.warn;
    console.warn = (m: string) => { warned.push(m); };
    try {
        for (const offer of [undefined, [1], '2', { 2: true }]) {
            const enclave = new Enclave(() => ({ status: 200 }));
            enclave.offer = offer;
            const s = await enclave.session();
            await s.request('GET', '/items?id=1', undefined, { headers: { 'Authorization': 'Bearer t', 'X-App': '1' } }).catch(() => undefined);
            const [o] = enclave.outer;
            assert.equal(o.init.method, 'GET');
            assert.ok(o.url.endsWith('/items?id=1'));
            assert.match(o.headers['authorization'], /^PrivasysSession [\w-]{22}$/, 'the caller\'s Authorization never leaves');
            assert.equal(Buffer.from(o.headers['x-privasys-sealed'], 'base64url')[3], 1, 'a version 1 envelope');
        }
    } finally {
        console.warn = warn;
    }
    assert.equal(warned.length, 4, 'once per host');
    assert.match(warned[0], /app\d+\.example\.test/);
});

test('a WebSocket refused after its open is opened again, with what was queued', async () => {
    for (const offer of [[1, 2], [1]]) {
        const enclave = new Enclave(() => ({ status: 200 }));
        enclave.offer = offer;
        const s = await enclave.session();
        const sockets: { protocols: string[]; sent: Buffer[] }[] = [];
        class Socket {
            readyState = 1;
            protocol = 'privasys.sealed.v1';
            sent: Buffer[] = [];
            onopen?: () => void;
            onmessage?: (e: { data: ArrayBuffer }) => void;
            onclose?: (e: { code: number; reason: string; wasClean: boolean }) => void;
            constructor(readonly url: string, readonly protocols: string[]) {
                sockets.push(this);
                setTimeout(() => this.onopen?.(), 1);
            }
            send(d: ArrayBuffer): void {
                this.sent.push(Buffer.from(d));
                if (this.sent.length > 1) return;
                setTimeout(() => {
                    if (sockets.length === 1) {
                        this.readyState = 3;
                        this.onclose?.({ code: 1008, reason: 'unknown or expired session', wasClean: true });
                        return;
                    }
                    this.onmessage?.({ data: new Uint8Array(enclave.ack(this.protocols[1], this.protocols[2], offer.includes(2))).buffer });
                }, 10);
            }
            close(): void { this.readyState = 3; }
        }
        const ws = s.openWebSocket('/ws', { WebSocketImpl: Socket as unknown as typeof WebSocket });
        ws.send('queued');
        await ws.ready;
        await new Promise((r) => setTimeout(r, 10));
        assert.deepEqual(sockets.map((x) => x.sent.length), [1, 2], `the open alone, then the open and the message (${offer})`);
        assert.equal(sockets[1].protocols[1], s.sessionId);
        assert.equal(enclave.bootstraps, 2);
    }
});

test('a WebSocket seals its query and headers in its first frame', async () => {
    const enclave = new Enclave(() => ({ status: 200 }));
    const s = await enclave.session();
    const sent: Buffer[] = [];
    let socket!: { url: string; protocols: string[]; say: (ctr: number, text: string) => void };
    class Socket {
        readyState = 1;
        protocol = 'privasys.sealed.v1';
        onopen?: () => void;
        onmessage?: (e: { data: ArrayBuffer }) => void;
        constructor(url: string, protocols: string[]) {
            const aad = () => `privasys-sealed/v2:ws:${url.slice(url.indexOf('/', 6))}:${protocols[1]}:${protocols[2]}`;
            socket = { url, protocols, say: (ctr, text) => {
                const f = enclave.seal(enclave.key(`ws-s2c/${protocols[2]}`), ctr, Buffer.from(text), aad());
                this.onmessage?.({ data: new Uint8Array(f).buffer });
            } };
            setTimeout(() => this.onopen?.(), 1);
        }
        send(d: ArrayBuffer): void {
            sent.push(Buffer.from(d));
            if (sent.length === 1) socket.say(0, 'ack');
        }
        close(): void { this.readyState = 3; }
    }
    const open = (path: string, headers?: HeadersInit) => s.openWebSocket(path, { WebSocketImpl: Socket as unknown as typeof WebSocket, headers });
    assert.throws(() => open('/ws', { Cookie: 'a=b' }), TypeError);

    const ws = open('/ws?token=secret', { Authorization: 'Bearer t' });
    const messages: string[] = [];
    const errors: string[] = [];
    ws.onMessage((d) => messages.push(Buffer.from(d).toString()));
    ws.onError((e) => errors.push(e.message));
    await ws.ready;
    assert.equal(socket.url, `wss://${enclave.host}/ws`, 'no query outside');
    const aad = `privasys-sealed/v2:ws:/ws:${enclave.sid}:${socket.protocols[2]}`;
    const key = enclave.key(`ws-c2s/${socket.protocols[2]}`);
    assert.deepEqual(decode(enclave.open(key, sent[0], aad).pt), { 2: '/ws?token=secret', 3: [['authorization', 'Bearer t']] });
    ws.send('hello');
    socket.say(1, 'one');
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(enclave.open(key, sent[1], aad).pt.toString(), 'hello');
    socket.say(3, 'three'); // frame 2 was dropped on the way
    await new Promise((r) => setTimeout(r, 20));
    assert.deepEqual(messages, ['one']);
    assert.equal(errors.length, 1, 'a missing frame is an error');

    const big = open('/ws', { 'X-Big': 'a'.repeat(5000) });
    await assert.rejects(big.ready);
});

test('concurrent requests reach the enclave in counter order, whatever the network does', async () => {
    // The relay refuses a counter lower than one it has already seen. A
    // network that holds each request for a random time would otherwise let
    // a later counter in first, and cost the earlier request a 401 "replay".
    const enclave = new Enclave((r) => ({ status: 200, body: r.target }));
    let next = 0;
    const refused: number[] = [];
    const network: typeof fetch = async (input, init = {}) => {
        if (String(input).endsWith('/__privasys/session-bootstrap')) return enclave.fetch(input, init);
        await new Promise((res) => setTimeout(res, Math.random() * 15));
        const { ctr } = decode(Buffer.from(init.body as Uint8Array)) as { ctr: number };
        if (ctr < next) { refused.push(ctr); return new Response('replay', { status: 401 }); }
        next = ctr + 1;
        return enclave.fetch(input, init);
    };
    const r = await PrivasysSession.resume({ host: enclave.host, getEncAuth: async () => enclave.voucher, fetchImpl: network });
    assert.ok('session' in r);
    const s = r.session;
    const answers = await Promise.all(Array.from({ length: 20 }, (_, i) => s.request('GET', `/item/${i}`)));
    assert.deepEqual(refused, [], 'no request was refused as a replay');
    answers.forEach((a, i) => assert.deepEqual([a.status, Buffer.from(a.body).toString()], [200, `/item/${i}`]));
});
