// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

import { test } from 'node:test';
import assert from 'node:assert/strict';

import { PrivasysAuth, pushExpiresIn } from '../src/client';

// The push says how long the page waits, in whole seconds, at most the
// broker's 15 minutes; a wait with no usable length says nothing.
test('a push announces the wait in whole seconds, at most 15 minutes', () => {
    assert.equal(pushExpiresIn(120_000), 120);
    assert.equal(pushExpiresIn(60_000), 60);
    assert.equal(pushExpiresIn(90_500), 91);
    assert.equal(pushExpiresIn(600_000), 600);
    assert.equal(pushExpiresIn(3_600_000), 900);
    assert.equal(pushExpiresIn(0), undefined);
    assert.equal(pushExpiresIn(-1), undefined);
    assert.equal(pushExpiresIn(Number.POSITIVE_INFINITY), undefined);
    assert.equal(pushExpiresIn(Number.NaN), undefined);
});

// notifyAndWait sends the adopter's timeout, or the default 120 s, to /notify.
test('the push to a returning user carries the page wait', async () => {
    const realFetch = globalThis.fetch;
    const realWS = (globalThis as { WebSocket?: unknown }).WebSocket;
    const bodies: Record<string, unknown>[] = [];
    globalThis.fetch = (async (url: unknown, init?: { body?: unknown }) => {
        if (String(url).endsWith('/notify')) bodies.push(JSON.parse(String(init?.body)));
        return new Response('{}', { status: 201 });
    }) as typeof fetch;
    // The wait itself is not under test: a socket that never opens, and whose
    // close ends the wait (and its timer).
    (globalThis as { WebSocket?: unknown }).WebSocket = class {
        static OPEN = 1; static CONNECTING = 0;
        readyState = 0;
        onopen: unknown; onmessage: unknown; onerror: unknown;
        onclose: ((e: { code: number }) => void) | null = null;
        close(code = 1000) { this.readyState = 3; this.onclose?.({ code }); }
        send() {}
    };
    try {
        for (const [timeout, want] of [[undefined, 120], [45_000, 45]] as const) {
            const auth = new PrivasysAuth({
                rpId: 'example.org', brokerUrl: 'wss://relay.example.org/relay',
                ...(timeout ? { timeout } : {}),
            } as ConstructorParameters<typeof PrivasysAuth>[0]);
            const wait = auth.notifyAndWait('ExponentPushToken[x]');
            await new Promise((r) => setTimeout(r, 50));
            auth.destroy();
            wait.catch(() => {});
            assert.equal(bodies.at(-1)?.expiresIn, want);
        }
    } finally {
        globalThis.fetch = realFetch;
        (globalThis as { WebSocket?: unknown }).WebSocket = realWS;
    }
});
