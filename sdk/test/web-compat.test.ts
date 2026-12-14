// The browser's fetch and WebSocket over an AppChannel. Runs under `node --test`.

import { test } from 'node:test';
import assert from 'node:assert/strict';

import { ChannelWebSocket, channelFetch } from '../src/client/web-compat';
import type { AppChannel, AppWebSocket } from '../src/client/types';

const HOST = 'app.example.test';

interface Sent { method: string; path: string; body?: Uint8Array; headers: Record<string, string> }

/** A channel that records what it is asked and answers `reply`. */
function fakeChannel(reply: (s: Sent) => { status: number; headers?: Record<string, string>; body?: string }) {
    const sent: Sent[] = [];
    const sockets: FakeSocket[] = [];
    const ch = {
        transport: 'sealed',
        state: 'ok',
        async stream(method: string, path: string, body?: unknown, init?: RequestInit) {
            const s: Sent = { method, path, body: body as Uint8Array | undefined, headers: (init?.headers ?? {}) as Record<string, string> };
            sent.push(s);
            const r = reply(s);
            const bytes = new TextEncoder().encode(r.body ?? '');
            return {
                status: r.status, headers: r.headers ?? {}, transport: 'sealed' as const,
                body: new ReadableStream<Uint8Array>({ start(c) { if (bytes.length) c.enqueue(bytes); c.close(); } }),
            };
        },
        async openWebSocket(path: string) {
            const s = new FakeSocket(path);
            sockets.push(s);
            return s;
        },
    } as unknown as AppChannel;
    return { ch, sent, sockets };
}

class FakeSocket implements AppWebSocket {
    open = false;
    sent: unknown[] = [];
    private msg?: (d: Uint8Array) => void;
    private closeCb?: (i: { code: number; reason: string; wasClean: boolean }) => void;
    private resolve!: () => void;
    readonly ready = new Promise<void>((r) => { this.resolve = r; });
    constructor(readonly path: string) {}
    opened() { this.open = true; this.resolve(); }
    deliver(s: string) { this.msg?.(new TextEncoder().encode(s)); }
    closedByServer(code: number) { this.closeCb?.({ code, reason: 'bye', wasClean: true }); }
    send(d: unknown) { this.sent.push(d); }
    onMessage(cb: (d: Uint8Array) => void) { this.msg = cb; return () => { this.msg = undefined; }; }
    onClose(cb: (i: { code: number; reason: string; wasClean: boolean }) => void) { this.closeCb = cb; }
    onError() { /* none */ }
    close() { this.open = false; }
}

const tick = () => new Promise((r) => setTimeout(r, 0));

test('fetch: same arguments, same Response, over the channel', async () => {
    const { ch, sent } = fakeChannel(() => ({ status: 201, headers: { 'content-type': 'application/json', 'x-a': '1' }, body: '{"ok":true}' }));
    const r = await channelFetch(ch, HOST, '/api/items?x=1', { method: 'POST', body: JSON.stringify({ a: 1 }), headers: { 'Content-Type': 'application/json', 'X-Token': 't' } });
    assert.equal(r.status, 201);
    assert.equal(r.headers.get('x-a'), '1');
    assert.deepEqual(await r.json(), { ok: true });
    assert.equal(sent[0].method, 'POST');
    assert.equal(sent[0].path, '/api/items?x=1');
    assert.equal(new TextDecoder().decode(sent[0].body), '{"a":1}');
    assert.equal(sent[0].headers['x-token'], 't');
});

test('fetch: the app\'s own absolute URL is fine, another origin is refused and never sent', async () => {
    const { ch, sent } = fakeChannel(() => ({ status: 200 }));
    await channelFetch(ch, HOST, `https://${HOST}/a`);
    await channelFetch(ch, HOST, new URL(`https://${HOST}/b?c=d`));
    await assert.rejects(channelFetch(ch, HOST, 'https://evil.example/x'), TypeError);
    await assert.rejects(channelFetch(ch, HOST, `https://${HOST}.evil.example/x`), TypeError);
    assert.deepEqual(sent.map((s) => s.path), ['/a', '/b?c=d']);
});

test('fetch: FormData and URLSearchParams keep the content type fetch gives them; GET sends no body', async () => {
    const { ch, sent } = fakeChannel(() => ({ status: 200 }));
    const form = new FormData();
    form.set('f', 'v');
    await channelFetch(ch, HOST, '/up', { method: 'POST', body: form });
    assert.match(sent[0].headers['content-type'], /^multipart\/form-data; boundary=/);
    assert.match(new TextDecoder().decode(sent[0].body), /name="f"[\s\S]*v/);
    await channelFetch(ch, HOST, '/q', { method: 'POST', body: new URLSearchParams({ a: 'b' }) });
    assert.match(sent[1].headers['content-type'], /application\/x-www-form-urlencoded/);
    await channelFetch(ch, HOST, '/g');
    assert.equal(sent[2].body, undefined);
});

test('fetch: a 204 has no body', async () => {
    const { ch } = fakeChannel(() => ({ status: 204 }));
    const r = await channelFetch(ch, HOST, '/x', { method: 'DELETE' });
    assert.equal(r.status, 204);
    assert.equal(r.body, null);
});

test('WebSocket: events, text messages, send and close, as a browser socket', async () => {
    const { ch, sockets } = fakeChannel(() => ({ status: 200 }));
    const ws = new ChannelWebSocket(ch, HOST, '/mux?x=1', { messages: 'text' });
    assert.equal(ws.readyState, ChannelWebSocket.CONNECTING);
    assert.equal(ws.url, `wss://${HOST}/mux?x=1`);
    const events: string[] = [];
    ws.onopen = () => events.push('open');
    ws.addEventListener('message', (e) => events.push(`message:${(e as MessageEvent).data}`));
    ws.onclose = (e) => events.push(`close:${e.code}`);
    await tick();
    assert.equal(sockets[0].path, '/mux?x=1');
    sockets[0].opened();
    await tick();
    assert.equal(ws.readyState, ws.OPEN);
    sockets[0].deliver('hello');
    ws.send('{"a":1}');
    assert.deepEqual(sockets[0].sent, ['{"a":1}']);
    sockets[0].closedByServer(1001);
    await tick();
    assert.equal(ws.readyState, ws.CLOSED);
    assert.deepEqual(events, ['open', 'message:hello', 'close:1001']);
});

test('WebSocket: binary messages follow binaryType; another host is refused', async () => {
    const { ch, sockets } = fakeChannel(() => ({ status: 200 }));
    const ws = new ChannelWebSocket(ch, HOST, `wss://${HOST}/bin`);
    ws.binaryType = 'arraybuffer';
    let got: unknown;
    ws.onmessage = (e) => { got = e.data; };
    await tick();
    sockets[0].opened();
    await tick();
    sockets[0].deliver('ab');
    assert.ok(got instanceof ArrayBuffer);
    assert.equal(new TextDecoder().decode(got as ArrayBuffer), 'ab');
    assert.throws(() => new ChannelWebSocket(ch, HOST, 'wss://evil.example/x'), SyntaxError);
});

test('WebSocket: a socket that never opens fails with error then close', async () => {
    const { ch } = fakeChannel(() => ({ status: 200 }));
    const ws = new ChannelWebSocket(ch, HOST, '/slow', { openTimeout: 20 });
    const events: string[] = [];
    ws.onerror = () => events.push('error');
    ws.onclose = (e) => events.push(`close:${e.code}`);
    await new Promise((r) => setTimeout(r, 60));
    assert.deepEqual(events, ['error', 'close:1006']);
    assert.equal(ws.readyState, ws.CLOSED);
});

test('WebSocket: sockets that keep failing to open are paced; one that opens resets it', async () => {
    const { ch, sockets } = fakeChannel(() => ({ status: 200 }));
    const closeAfter = async (): Promise<number> => {
        const started = Date.now();
        const ws = new ChannelWebSocket(ch, HOST, '/dead', { openTimeout: 10 });
        await new Promise<void>((resolve) => { ws.onclose = () => resolve(); });
        return Date.now() - started;
    };
    assert.ok(await closeAfter() < 200, 'the first failure is reported at once');
    const second = await closeAfter();
    assert.ok(second >= 450, `the second waits about half a second (${second} ms)`);
    // A socket that opens clears the count.
    const ok = new ChannelWebSocket(ch, HOST, '/live');
    await tick();
    sockets[sockets.length - 1].opened();
    await tick();
    assert.equal(ok.readyState, ok.OPEN);
    assert.ok(await closeAfter() < 200, 'after an open, a failure is reported at once again');
});
