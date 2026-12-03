// Silent rebind on an unsealed 401: every request that hits it at the same
// moment must share ONE voucher-backed bootstrap (the enclave budgets them
// per session), and the session must report its liveness while doing so.
// Runs under `node --test` with Node's WebCrypto and Response globals.

import { test } from 'node:test';
import assert from 'node:assert/strict';

import { PrivasysSession, type EncAuthEnvelope, type SealedSessionState } from '../src/enclave-session';

const b64u = (b: Uint8Array) => Buffer.from(b).toString('base64url');

/** A P-256 keypair the enclave side would hold (its enc_pub). */
async function encKey(): Promise<{ priv: CryptoKey; pubRaw: Uint8Array }> {
    const kp = (await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits'])) as CryptoKeyPair;
    return { priv: kp.privateKey, pubRaw: new Uint8Array(await crypto.subtle.exportKey('raw', kp.publicKey)) };
}

/** Minimal EncAuth payload: CBOR map(10) with enc_pub at key 6 (what the
 *  SDK pins the bootstrap response against); every other value is 0. */
function voucherFor(encPub: Uint8Array): EncAuthEnvelope {
    const out: number[] = [0xaa];
    for (let k = 0; k < 10; k++) {
        out.push(k);
        if (k === 6) out.push(0x58, encPub.byteLength, ...encPub);
        else out.push(0x00);
    }
    return { v: 1, payload: b64u(new Uint8Array(out)), hw_sig: '', idp_sig: '' };
}

test('parallel unsealed 401s share one rebind and report liveness', async () => {
    const enclave = await encKey();
    const sdk = (await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits'])) as CryptoKeyPair;
    const sessionId = b64u(crypto.getRandomValues(new Uint8Array(16)));

    let bootstraps = 0;
    const fetchImpl: typeof fetch = async (input) => {
        const url = String(input);
        if (url.endsWith('/__privasys/session-bootstrap')) {
            bootstraps++;
            await new Promise((r) => setTimeout(r, 20)); // let the others pile up
            return new Response(
                JSON.stringify({ session_id: b64u(crypto.getRandomValues(new Uint8Array(16))), enc_pub: b64u(enclave.pubRaw), sub: 'holder-1' }),
                { status: 200, headers: { 'Content-Type': 'application/json' } },
            );
        }
        // The enclave forgot the session: an UNSEALED 401, every time.
        return new Response('unknown or expired session', { status: 401, headers: { 'Content-Type': 'text/plain' } });
    };

    const session = await PrivasysSession.fromHandshake({
        host: 'app.example.test',
        sessionId,
        sdkPrivateKey: sdk.privateKey,
        encPub: b64u(enclave.pubRaw),
        fetchImpl,
        getEncAuth: async () => voucherFor(enclave.pubRaw),
    });
    const states: SealedSessionState[] = [];
    session.onStateChange = (s) => states.push(s);

    const before = session.sessionId;
    const results = await Promise.all([
        session.request('GET', '/api/one'),
        session.request('GET', '/api/two'),
        session.request('GET', '/api/three'),
    ]);

    assert.equal(bootstraps, 1, 'three concurrent 401s must cost one bootstrap');
    assert.notEqual(session.sessionId, before, 'the session adopted the rebound id');
    for (const r of results) assert.equal(r.status, 401); // still 401 here: the stub never recovers
    assert.deepEqual(states.map((s) => s.status), ['recovering', 'ok']);
});

test('a refused voucher reports reapproval-required with the reason', async () => {
    const enclave = await encKey();
    const sdk = (await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits'])) as CryptoKeyPair;
    const fetchImpl: typeof fetch = async (input) => {
        if (String(input).endsWith('/__privasys/session-bootstrap')) {
            return new Response(
                JSON.stringify({ session_id: 'x', enc_pub: b64u(enclave.pubRaw), encauth_reject: 'workload-changed' }),
                { status: 200, headers: { 'Content-Type': 'application/json' } },
            );
        }
        return new Response('unknown or expired session', { status: 401 });
    };
    const session = await PrivasysSession.fromHandshake({
        host: 'app.example.test',
        sessionId: b64u(crypto.getRandomValues(new Uint8Array(16))),
        sdkPrivateKey: sdk.privateKey,
        encPub: b64u(enclave.pubRaw),
        fetchImpl,
        getEncAuth: async () => voucherFor(enclave.pubRaw),
    });
    const states: SealedSessionState[] = [];
    session.onStateChange = (s) => states.push(s);
    const r = await session.request('GET', '/api/one');
    assert.equal(r.status, 401);
    assert.deepEqual(states, [
        { status: 'recovering' },
        { status: 'reapproval-required', reason: 'workload-changed' },
    ]);
});

/** The sealed reply an enclave sends: CBOR map {v, ctr, ct}. */
function sealedEnvelope(ctr: number, ct: Uint8Array): Uint8Array {
    const text = (s: string) => [0x60 + s.length, ...new TextEncoder().encode(s)];
    const bytes = ct.byteLength < 24 ? [0x40 + ct.byteLength] : [0x58, ct.byteLength];
    return new Uint8Array([0xa3, ...text('v'), 0x01, ...text('ctr'), ctr, ...text('ct'), ...bytes, ...ct]);
}

test('a reply sealed before a concurrent rebind still opens', async () => {
    const enclave = await encKey();
    const sdk = (await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits'])) as CryptoKeyPair;
    const sessionId = b64u(crypto.getRandomValues(new Uint8Array(16)));

    let rebound!: () => void;
    const reboundDone = new Promise<void>((r) => (rebound = r));
    let original: { aead: CryptoKey; s2cPrefix: Uint8Array } | undefined;

    const fetchImpl: typeof fetch = async (input) => {
        const url = String(input);
        if (url.endsWith('/__privasys/session-bootstrap')) {
            setTimeout(rebound, 0);
            return new Response(
                JSON.stringify({ session_id: b64u(crypto.getRandomValues(new Uint8Array(16))), enc_pub: b64u(enclave.pubRaw), sub: 'holder-1' }),
                { status: 200, headers: { 'Content-Type': 'application/json' } },
            );
        }
        if (url.endsWith('/api/slow')) {
            // Answered by the session it was sent on, but only after another
            // request has rebound the session in place.
            await reboundDone;
            const nonce = new Uint8Array(12);
            nonce.set(original!.s2cPrefix.subarray(0, 4), 0);
            new DataView(nonce.buffer).setBigUint64(4, 0n, false);
            const ad = new TextEncoder().encode(`GET:/api/slow:${sessionId}`);
            const ct = new Uint8Array(await crypto.subtle.encrypt(
                { name: 'AES-GCM', iv: nonce, additionalData: ad }, original!.aead, new TextEncoder().encode('{"ok":true}')));
            return new Response(sealedEnvelope(0, ct), { status: 200, headers: { 'Content-Type': 'application/privasys-sealed+cbor' } });
        }
        // Any other request finds the session forgotten (the enclave restarted).
        return new Response('unknown or expired session', { status: 401, headers: { 'Content-Type': 'text/plain' } });
    };

    const session = await PrivasysSession.fromHandshake({
        host: 'app.example.test',
        sessionId,
        sdkPrivateKey: sdk.privateKey,
        encPub: b64u(enclave.pubRaw),
        fetchImpl,
        getEncAuth: async () => voucherFor(enclave.pubRaw),
    });
    original = (session as unknown as { keys: { aead: CryptoKey; s2cPrefix: Uint8Array } }).keys;

    const slow = session.request('GET', '/api/slow');
    await session.request('GET', '/api/fast'); // rebinds the session in place
    assert.notEqual(session.sessionId, sessionId, 'the session rebound while /api/slow was in flight');
    const r = await slow;
    assert.equal(r.status, 200);
    assert.equal(new TextDecoder().decode(r.body), '{"ok":true}');
});

test('a late 401 from a session already rebound retries without a second bootstrap', async () => {
    const enclave = await encKey();
    const sdk = (await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits'])) as CryptoKeyPair;
    const sessionId = b64u(crypto.getRandomValues(new Uint8Array(16)));

    let bootstraps = 0;
    let rebound!: () => void;
    const reboundDone = new Promise<void>((r) => (rebound = r));
    const live = new Set<string>();

    const fetchImpl: typeof fetch = async (input, init) => {
        const url = String(input);
        if (url.endsWith('/__privasys/session-bootstrap')) {
            bootstraps++;
            const id = b64u(crypto.getRandomValues(new Uint8Array(16)));
            live.add(id);
            setTimeout(rebound, 0);
            return new Response(
                JSON.stringify({ session_id: id, enc_pub: b64u(enclave.pubRaw), sub: 'holder-1' }),
                { status: 200, headers: { 'Content-Type': 'application/json' } },
            );
        }
        const auth = new Headers(init?.headers).get('Authorization') ?? '';
        const onSession = auth.split(' ')[1] ?? '';
        if (url.endsWith('/api/slow') && onSession === sessionId) {
            // The enclave restarted: this request on the first session is
            // refused, but only after another request has rebound it.
            await reboundDone;
            return new Response('unknown or expired session', { status: 401, headers: { 'Content-Type': 'text/plain' } });
        }
        if (live.has(onSession)) {
            // A live session's reply; the test only checks the status, and
            // 503 is one that passes without a seal.
            return new Response(null, { status: 503 });
        }
        return new Response('unknown or expired session', { status: 401, headers: { 'Content-Type': 'text/plain' } });
    };

    const session = await PrivasysSession.fromHandshake({
        host: 'app.example.test',
        sessionId,
        sdkPrivateKey: sdk.privateKey,
        encPub: b64u(enclave.pubRaw),
        fetchImpl,
        getEncAuth: async () => voucherFor(enclave.pubRaw),
    });

    const slow = session.request('GET', '/api/slow');
    const fast = await session.request('GET', '/api/fast'); // rebinds the session in place
    assert.equal(fast.status, 503);
    assert.equal(bootstraps, 1);
    const r = await slow;
    assert.equal(r.status, 503, 'the straggler was retried on the live session');
    assert.equal(bootstraps, 1, 'its late 401 did not start a second bootstrap');
});

test('a refused rebind is not retried by later requests', async () => {
    const enclave = await encKey();
    const sdk = (await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits'])) as CryptoKeyPair;
    let bootstraps = 0;
    const fetchImpl: typeof fetch = async (input) => {
        const url = String(input);
        if (url.endsWith('/__privasys/session-bootstrap')) {
            bootstraps++;
            // The enclave refuses the voucher (e.g. it pins the previous version).
            return new Response('encauth rejected', {
                status: 403,
                headers: { 'Content-Type': 'text/plain', 'X-Privasys-EncAuth-Reject': 'workload-digest' },
            });
        }
        return new Response('unknown or expired session', { status: 401, headers: { 'Content-Type': 'text/plain' } });
    };
    const session = await PrivasysSession.fromHandshake({
        host: 'app.example.test',
        sessionId: b64u(crypto.getRandomValues(new Uint8Array(16))),
        sdkPrivateKey: sdk.privateKey,
        encPub: b64u(enclave.pubRaw),
        fetchImpl,
        getEncAuth: async () => voucherFor(enclave.pubRaw),
    });
    const states: SealedSessionState[] = [];
    session.onStateChange = (s) => states.push(s);

    for (let i = 0; i < 8; i++) {
        const r = await session.request('GET', '/v1/me');
        assert.equal(r.status, 401);
    }
    assert.equal(bootstraps, 1, 'one refused bootstrap, then no more');
    assert.equal(states.at(-1)?.status, 'reapproval-required');
});

/** A session whose enclave forgot it, with `bootstrap` answering each attempt
 *  and no real delay between retries. */
async function restartedHost(bootstrap: (attempt: number, enc: Uint8Array) => Response) {
    const enclave = await encKey();
    const sdk = (await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits'])) as CryptoKeyPair;
    const counts = { bootstraps: 0, vouchers: 0 };
    const fetchImpl: typeof fetch = async (input) => {
        if (String(input).endsWith('/__privasys/session-bootstrap')) {
            return bootstrap(++counts.bootstraps, enclave.pubRaw);
        }
        return new Response('unknown or expired session', { status: 401, headers: { 'Content-Type': 'text/plain' } });
    };
    const session = await PrivasysSession.fromHandshake({
        host: 'app.example.test',
        sessionId: b64u(crypto.getRandomValues(new Uint8Array(16))),
        sdkPrivateKey: sdk.privateKey,
        encPub: b64u(enclave.pubRaw),
        fetchImpl,
        getEncAuth: async () => {
            counts.vouchers++;
            return voucherFor(enclave.pubRaw);
        },
    });
    (session as unknown as { rebindUnavailableWaitsMs: number[] }).rebindUnavailableWaitsMs = [1, 1, 1];
    const states: SealedSessionState[] = [];
    session.onStateChange = (s) => states.push(s);
    return { session, states, counts };
}

const accepted = (enc: Uint8Array) => new Response(
    JSON.stringify({ session_id: b64u(crypto.getRandomValues(new Uint8Array(16))), enc_pub: b64u(enc), sub: 'holder' }),
    { status: 200, headers: { 'Content-Type': 'application/json' } },
);

for (const status of [404, 502, 503]) {
    test(`a bootstrap answered ${status} while the app loads recovers with no approval`, async () => {
        const { session, states, counts } = await restartedHost((attempt, enc) =>
            attempt < 3 ? new Response('not ready', { status }) : accepted(enc));
        const before = session.sessionId;
        await session.request('GET', '/api/one');
        assert.equal(counts.bootstraps, 3, 'retried until the app answered');
        assert.equal(counts.vouchers, 3, 'each retry carried a current voucher');
        assert.notEqual(session.sessionId, before, 'the session adopted the rebound id');
        assert.deepEqual(states, [
            { status: 'recovering' },
            { status: 'recovering', reason: 'unavailable' },
            { status: 'ok' },
        ]);
    });
}

test('an enclave that changed still asks for approval once it answers', async () => {
    const { states, session, counts } = await restartedHost((attempt, enc) => attempt < 2
        ? new Response('unknown host', { status: 404 })
        : new Response(JSON.stringify({ session_id: 'x', enc_pub: b64u(enc), encauth_reject: 'enc-changed' }), {
            status: 200,
            headers: { 'Content-Type': 'application/json' },
        }));
    await session.request('GET', '/api/one');
    await session.request('GET', '/api/two');
    assert.equal(counts.bootstraps, 2, 'a refusal is final: no later request tries again');
    assert.deepEqual(states.at(-1), { status: 'reapproval-required', reason: 'enc-changed' });
});

test('an app still loading after the waits is retried by the next request', async () => {
    let loaded = false;
    const { session, states, counts } = await restartedHost((_attempt, enc) =>
        loaded ? accepted(enc) : new Response('unknown host', { status: 404 }));
    await session.request('GET', '/api/one');
    assert.equal(counts.bootstraps, 4, 'one attempt and three bounded retries');
    assert.deepEqual(states.at(-1), { status: 'recovering', reason: 'unavailable' });
    loaded = true;
    await session.request('GET', '/api/two');
    assert.deepEqual(states.at(-1), { status: 'ok' });
});

test('a bootstrap the enclave forbids is still a refusal', async () => {
    const { session, states, counts } = await restartedHost(() => new Response('forbidden', { status: 403 }));
    await session.request('GET', '/api/one');
    assert.equal(counts.bootstraps, 1);
    assert.deepEqual(states.at(-1), { status: 'reapproval-required', reason: 'rejected' });
});

test('each bootstrap asks for a voucher with its own key, and sends that key', async () => {
    const enclave = await encKey();
    const asked: string[] = [];
    const sent: { sdk_pub: string; encauth: EncAuthEnvelope }[] = [];
    const fetchImpl: typeof fetch = async (input, init) => {
        if (!String(input).endsWith('/__privasys/session-bootstrap')) return new Response('unknown session', { status: 401 });
        sent.push(JSON.parse(String(init?.body)));
        return sent.length === 2 ? new Response('not ready', { status: 503 }) : accepted(enclave.pubRaw);
    };
    const getEncAuth = async (sdkPub: Uint8Array) => {
        asked.push(b64u(sdkPub));
        // The identity provider cannot answer once, in the middle of the rebind.
        if (asked.length === 3) throw new Error('502');
        return { ...voucherFor(enclave.pubRaw), bind: `for ${b64u(sdkPub)}` };
    };
    const r = await PrivasysSession.resume({ host: 'app.example.test', getEncAuth, fetchImpl });
    assert.ok('session' in r);
    (r.session as unknown as { rebindUnavailableWaitsMs: number[] }).rebindUnavailableWaitsMs = [1, 1, 1];
    const states: SealedSessionState[] = [];
    r.session.onStateChange = (s) => states.push(s);
    await r.session.request('GET', '/x');
    assert.equal(asked.length, 4);
    assert.equal(new Set(asked).size, 4, 'never the same key twice');
    assert.deepEqual(sent.map((b) => b.sdk_pub), [asked[0], asked[1], asked[3]]);
    for (const b of sent) assert.equal(b.encauth.bind, `for ${b.sdk_pub}`);
    assert.equal(states.at(-1)?.status, 'ok', 'and no approval was asked for');
});

test('a voucher that is gone in the middle of a rebind asks for an approval', async () => {
    const { session, states, counts } = await restartedHost(() => new Response('not ready', { status: 503 }));
    const s = session as unknown as { getEncAuth: () => Promise<EncAuthEnvelope | null> };
    const get = s.getEncAuth;
    s.getEncAuth = async () => (counts.vouchers === 2 ? null : get());
    await session.request('GET', '/x');
    assert.equal(counts.bootstraps, 2);
    assert.deepEqual(states.at(-1), { status: 'reapproval-required', reason: 'no-voucher' });
});
