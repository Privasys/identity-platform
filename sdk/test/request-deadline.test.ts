// A request waits for the app only so long: AppRequestInit.timeout.

import { test } from 'node:test';
import assert from 'node:assert/strict';

import { Channel } from '../src/client/app-channel';
import { RequestTimeoutError } from '../src/client/types';

/** A transport whose requests answer after `ms`, or never; each honours its signal. */
function channel(ms: number | null) {
    const ch = new Channel('app.example.test');
    const seen: (AbortSignal | undefined)[] = [];
    const answer = (init?: RequestInit) => new Promise((resolve, reject) => {
        seen.push(init?.signal ?? undefined);
        init?.signal?.addEventListener('abort', () => reject(new DOMException('aborted', 'AbortError')));
        if (ms !== null) setTimeout(() => resolve({ status: 200, headers: {}, body: new Uint8Array(), transport: 'sealed' }), ms);
    });
    ch.use({
        kind: 'sealed',
        request: (_m: string, _p: string, _b: unknown, init?: RequestInit) => answer(init),
        stream: (_m: string, _p: string, _b: unknown, init?: RequestInit) => answer(init),
        openWebSocket: () => { throw new Error('no'); },
    } as never);
    return { ch, seen };
}

test('no answer within the timeout: RequestTimeoutError, and the request is aborted', async () => {
    const { ch, seen } = channel(null);
    await assert.rejects(ch.request('POST', '/x', {}, { timeout: 30 }), (e: unknown) => e instanceof RequestTimeoutError && e.timeout === 30 && /POST \/x/.test(e.message));
    assert.equal(seen[0]?.aborted, true);
});

test('an answer in time is returned, and timeout is not passed on', async () => {
    const { ch } = channel(5);
    const r = await ch.request('GET', '/y', undefined, { timeout: 500 });
    assert.equal(r.status, 200);
});

test('timeout 0 waits for ever; the caller\'s own signal still aborts, as itself', async () => {
    const { ch, seen } = channel(null);
    const ctl = new AbortController();
    const p = ch.request('GET', '/z', undefined, { timeout: 0, signal: ctl.signal });
    await new Promise((r) => setTimeout(r, 20));
    ctl.abort();
    await assert.rejects(p, (e: unknown) => !(e instanceof RequestTimeoutError));
    assert.equal(seen[0]?.aborted, true);
    const { ch: ch2 } = channel(null);
    const ctl2 = new AbortController();
    const p2 = ch2.request('GET', '/w', undefined, { timeout: 5000, signal: ctl2.signal });
    ctl2.abort();
    await assert.rejects(p2, (e: unknown) => !(e instanceof RequestTimeoutError));
});

test('a stream\'s deadline covers its headers only; the caller can still abort its body', async () => {
    const { ch, seen } = channel(5);
    const ctl = new AbortController();
    await ch.stream('GET', '/s', undefined, { timeout: 50, signal: ctl.signal });
    await new Promise((r) => setTimeout(r, 80));
    assert.equal(seen[0]?.aborted, false, 'no deadline once the headers came');
    ctl.abort();
    assert.equal(seen[0]?.aborted, true, 'the caller\'s abort still reaches it');
});
