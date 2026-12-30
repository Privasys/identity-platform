// An enclave app behind the relay, for the tests: written with node:crypto
// and none of the SDK's encoding.

import assert from 'node:assert/strict';
import { createCipheriv, createDecipheriv, createECDH, createHash, hkdfSync, randomBytes } from 'node:crypto';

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
export function decode(buf: Buffer): unknown {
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

export interface Outer { url: string; init: RequestInit; headers: Record<string, string> }
export interface Inner { method: string; target: string; headers: Record<string, string>; body: string; replaces?: [string, number] }
interface Answer { status: number; headers?: [string, string][]; body?: string; chunks?: string[] }

let enclaves = 0;

/** An enclave app behind the relay, and the voucher its wallet signed. */
export class Enclave {
    /** A host of its own: the SDK remembers which hosts have offered version 2. */
    readonly host = `app${++enclaves}.example.test`;
    readonly ecdh = createECDH('prime256v1');
    voucher!: EncAuthEnvelope;
    readonly outer: Outer[] = [];
    readonly inner: Inner[] = [];
    bootstraps = 0;
    offer: unknown = [1, 2];
    /** Refuse the voucher, for this reason. As the relay does, the answer then offers no version 2. */
    reject: string | null = null;
    /** Keys from another voucher than the one sent, as after a swap. */
    otherVoucher = false;
    forget = false;
    tamper: (r: Response) => Promise<Response> = async (r) => r;
    /** Runs as a bootstrap arrives, before it is answered. */
    onBootstrap: () => void | Promise<void> = () => undefined;
    sid = '';
    private salt = Buffer.alloc(0);
    private shared = Buffer.alloc(0);
    private s2c = 0;

    constructor(readonly answer: (r: Inner) => Answer) {
        this.ecdh.generateKeys();
        this.approve(0);
    }

    /** The wallet approves the app, each `round` with another voucher. */
    approve(round: number): void {
        const pub = this.ecdh.getPublicKey();
        this.voucher = { v: 1, hw_sig: '', idp_sig: '', payload: b64u(Buffer.concat([Buffer.from([0xaa]),
            ...Array.from({ length: 10 }, (_, k) => k === 6 ? Buffer.concat([Buffer.from([6, 0x58, 65]), pub]) : Buffer.from([k, k === 0 ? round : 0]))])) };
    }

    key(info: string): Buffer {
        return Buffer.from(hkdfSync('sha256', this.shared, this.salt, `privasys-session/v2/${info}`, 32));
    }

    /** The relay's acknowledgement of the stream open on /ws. */
    ack(sid: string, stream: string, v2: boolean): Buffer {
        if (v2) return this.seal(this.key(`ws-s2c/${stream}`), 0, Buffer.from('ack'), `privasys-sealed/v2:ws:/ws:${sid}:${stream}`);
        return this.sealV1(`ws-s2c/${stream}`, 0, Buffer.from('ack'), `WS:/ws:${sid}:${stream}`);
    }

    private v1(info: string, n: number): Buffer {
        return Buffer.from(hkdfSync('sha256', this.shared, Buffer.from(this.sid, 'base64url'), info, n));
    }

    private nonceV1(dir: string, ctr: number): Buffer {
        const n = Buffer.alloc(8);
        n.writeUInt32BE(ctr, 4);
        return Buffer.concat([this.v1(`privasys-dir/${dir}`, 4), n]);
    }

    private sealV1(dir: string, ctr: number, pt: Buffer, aad: string): Buffer {
        const c = createCipheriv('aes-256-gcm', this.v1('privasys-session/v1', 32), this.nonceV1(dir, ctr)).setAAD(Buffer.from(aad));
        const ct = Buffer.concat([c.update(pt), c.final(), c.getAuthTag()]);
        return Buffer.concat([Buffer.from([0xa3]), tstr('v'), head(0, 1), tstr('ctr'), head(0, ctr), tstr('ct'), bstr(ct)]);
    }

    /** A version 1 request, or null when this is none: its method, path and headers are the outer ones. */
    private answerV1(path: string, init: RequestInit): Response | null {
        const headers = Object.fromEntries(new Headers(init.headers));
        const inHeader = headers['x-privasys-sealed'];
        const bytes = inHeader ? Buffer.from(inHeader, 'base64url') : Buffer.from(init.body as Uint8Array);
        const env = decode(bytes) as { v: number; ctr: number; ct: Buffer };
        if (env.v !== 1) return null;
        const aad = `${init.method}:${path}:${this.sid}`;
        const d = createDecipheriv('aes-256-gcm', this.v1('privasys-session/v1', 32), this.nonceV1('c2s', env.ctr))
            .setAAD(Buffer.from(aad)).setAuthTag(env.ct.subarray(-16));
        const inner: Inner = { method: init.method!, target: path, headers, body: Buffer.concat([d.update(env.ct.subarray(0, -16)), d.final()]).toString() };
        this.inner.push(inner);
        const a = this.answer(inner);
        return new Response(this.sealV1('s2c', this.s2c++, Buffer.from(a.body ?? ''), aad), {
            headers: { 'Content-Type': 'application/privasys-sealed+cbor', 'X-Privasys-Inner-Status': String(a.status) },
        });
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
            await this.onBootstrap();
            if (this.reject) return Response.json({ session_id: b64u(randomBytes(16)), enc_pub: b64u(this.ecdh.getPublicKey()), encauth_reject: this.reject });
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
        const v1 = this.answerV1(raw, init);
        if (v1) return v1;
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

    resume(requireSealedHeaders?: () => boolean): ReturnType<typeof PrivasysSession.resume> {
        return PrivasysSession.resume({ host: this.host, getEncAuth: async () => this.voucher, fetchImpl: this.fetch, requireSealedHeaders });
    }

    async session(requireSealedHeaders?: () => boolean): Promise<PrivasysSession> {
        const r = await this.resume(requireSealedHeaders);
        assert.ok('session' in r, 'error' in r ? r.error : '');
        return r.session;
    }
}
