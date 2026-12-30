// A page can require sealed request headers (wire version 2) for a host: the
// session is then never made, renewed or used without them. Runs under
// `node --test`.

import { test } from 'node:test';
import assert from 'node:assert/strict';

import { HeadersNotSealedError } from '../src/enclave-session';
import { Enclave } from './enclave';

const ok = () => ({ status: 200, body: 'ok' });
const refused = (host: string) => (e: unknown) => e instanceof HeadersNotSealedError && e.host === host;
const SECRET = { headers: { 'X-App-Auth': 'secret' } };
console.warn = () => undefined;

test('a host that offers sealed headers works as without the option', async () => {
    const enclave = new Enclave(ok);
    const s = await enclave.session(() => true);
    assert.equal(s.sealsHeaders, true);
    assert.equal((await s.request('POST', '/x?q=secret', {}, SECRET)).status, 200);
    enclave.forget = true;
    assert.equal((await s.request('POST', '/x', {}, SECRET)).status, 200, 'and after a rebind');
    assert.equal(enclave.bootstraps, 2);
});

test('a host that does not offer them gives no session', async () => {
    for (const offer of [undefined, [1], '2', { 2: true }, ['2']]) {
        const enclave = new Enclave(ok);
        enclave.offer = offer;
        assert.deepEqual(await enclave.resume(() => true), { error: 'headers-not-sealed', reason: undefined });
        assert.equal(enclave.outer.length, 0);
    }
});

test('a refused approval is still a refused approval', async () => {
    const enclave = new Enclave(ok);
    enclave.reject = 'workload-changed';
    assert.deepEqual(await enclave.resume(() => true), { error: 'rejected', reason: 'workload-changed' });
});

test('without the option, version 1 works', async () => {
    const enclave = new Enclave(ok);
    enclave.offer = undefined;
    const s = await enclave.session();
    assert.equal(s.sealsHeaders, false);
    const r = await s.request('POST', '/x', { a: 1 });
    assert.deepEqual([r.status, r.sealed, Buffer.from(r.body).toString(), enclave.inner[0].body], [200, true, 'ok', '{"a":1}']);
});

test('a rebind that no longer offers them sends nothing again, and says so', async () => {
    for (const send of ['request', 'stream'] as const) {
        const enclave = new Enclave(ok);
        const s = await enclave.session(() => true);
        const states: string[] = [];
        s.onStateChange = (st) => states.push(st.status);
        enclave.offer = undefined;
        enclave.forget = true;
        await assert.rejects(s[send]('POST', '/write', {}, SECRET), refused(enclave.host));
        assert.equal(enclave.outer.length, 1, 'only the first copy, sealed on version 2');
        assert.deepEqual(states, ['recovering', 'headers-not-sealed']);
    }
});

test('two requests in flight across that rebind are both refused, over one bootstrap', async () => {
    const enclave = new Enclave(ok);
    const s = await enclave.session(() => true);
    enclave.offer = undefined;
    enclave.forget = true;
    enclave.onBootstrap = () => new Promise((r) => setTimeout(r, 20));
    const got = await Promise.allSettled([s.request('POST', '/a', {}), s.request('POST', '/b', {})]);
    for (const g of got) assert.ok(g.status === 'rejected' && refused(enclave.host)(g.reason));
    assert.deepEqual([enclave.outer.length, enclave.bootstraps], [2, 2]);
});

test('an open version 1 session sends nothing once the page requires them', async () => {
    const enclave = new Enclave(ok);
    enclave.offer = undefined;
    let required = false;
    const s = await enclave.session(() => required);
    await s.request('POST', '/before', {});
    required = true;
    await assert.rejects(s.request('POST', '/x', {}, SECRET), refused(enclave.host));
    await assert.rejects(s.request('GET', '/x', undefined, SECRET), refused(enclave.host));
    await assert.rejects(s.stream('POST', '/x', {}, SECRET), refused(enclave.host));
    let opened = 0;
    class Socket { constructor() { opened++; } }
    assert.throws(() => s.openWebSocket('/ws?token=secret', { WebSocketImpl: Socket as unknown as typeof WebSocket }), refused(enclave.host));
    assert.deepEqual([enclave.outer.length, opened], [1, 0]);
});

test('a page that requires them while the bootstrap is in flight is heard', async () => {
    const enclave = new Enclave(ok);
    enclave.offer = undefined;
    let required = false;
    enclave.onBootstrap = () => { required = true; };
    assert.deepEqual(await enclave.resume(() => required), { error: 'headers-not-sealed', reason: undefined });
});
