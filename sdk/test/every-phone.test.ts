// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

import { test } from 'node:test';
import assert from 'node:assert/strict';

import { PrivasysAuth, relayFields } from '../src/client';
import { isReachHandle } from '../src/reach-handle';
import { SessionManager } from '../src/session';

const store = new Map<string, string>();
(globalThis as unknown as { localStorage: Storage }).localStorage = {
    getItem: (k: string) => store.get(k) ?? null,
    setItem: (k: string, v: string) => { store.set(k, v); },
    removeItem: (k: string) => { store.delete(k); },
    clear: () => store.clear(),
    key: () => null,
    length: 0,
} as Storage;

const HANDLE = 'prh1.AAAAAAAAAAAAAAAAAAAAAA';

test('a reach handle is prh1. and base64url, nothing else', () => {
    assert.ok(isReachHandle(HANDLE));
    for (const v of ['', 'prh1.', 'prh1.short', 'ExponentPushToken[x]', 'prh1.' + 'a'.repeat(65), 'prh1.AAAAAAAAAAAAAAAA AAAAA', 42, undefined]) {
        assert.equal(isReachHandle(v), false, String(v));
    }
});

test('the relay fields privasys.id keeps are strings, with no app name', () => {
    const before = Math.floor(Date.now() / 1000);
    const out = relayFields({
        sessionId: 's1', rpId: 'privasys.id', appName: 'Your Bank', origin: 'privasys.id',
        brokerUrl: 'wss://relay.example/relay', expiresIn: 120, descriptorHash: 'h',
        mode: 'session-relay', extraAppHosts: ['a.example', 'b.example'], spend: undefined,
    });
    assert.equal(out.appName, undefined);
    assert.equal(out.expiresIn, undefined);
    assert.equal(out.spend, undefined);
    assert.equal(out.extraAppHosts, '["a.example","b.example"]');
    const at = Number(out.expiresAt);
    assert.ok(at >= before + 120 && at <= before + 121);
    for (const v of Object.values(out)) assert.equal(typeof v, 'string');
});

function withFakes(run: (calls: { url: string; body: Record<string, unknown> }[]) => Promise<void>) {
    return async () => {
        const realFetch = globalThis.fetch;
        const realWS = (globalThis as { WebSocket?: unknown }).WebSocket;
        const calls: { url: string; body: Record<string, unknown> }[] = [];
        globalThis.fetch = (async (url: unknown, init?: { body?: unknown }) => {
            let body: Record<string, unknown> = {};
            try { body = JSON.parse(String(init?.body)); } catch { /* none */ }
            calls.push({ url: String(url), body });
            return new Response('{"ok":true}', { status: 200 });
        }) as typeof fetch;
        (globalThis as { WebSocket?: unknown }).WebSocket = class {
            static OPEN = 1; static CONNECTING = 0;
            readyState = 0;
            onopen: unknown; onmessage: unknown; onerror: unknown;
            onclose: ((e: { code: number }) => void) | null = null;
            close(code = 1000) { this.readyState = 3; this.onclose?.({ code }); }
            send() {}
        };
        try {
            await run(calls);
        } finally {
            globalThis.fetch = realFetch;
            (globalThis as { WebSocket?: unknown }).WebSocket = realWS;
        }
    };
}

const config = {
    rpId: 'privasys.id', brokerUrl: 'wss://relay.example/relay', appName: 'Your Bank',
    clientId: 'c1', notifyUrl: 'https://privasys.id/session/notify',
} as ConstructorParameters<typeof PrivasysAuth>[0];

test('a reach handle is notified at privasys.id, never at the relay', withFakes(async (calls) => {
    const auth = new PrivasysAuth(config);
    const wait = auth.notifyAndWait(HANDLE, 'sid-1');
    await new Promise((r) => setTimeout(r, 50));
    auth.destroy();
    wait.catch(() => {});
    const notify = calls.filter((c) => c.url.endsWith('/notify'));
    assert.equal(notify.length, 1);
    assert.equal(notify[0].url, 'https://privasys.id/session/notify');
    assert.equal(notify[0].body.session_id, 'sid-1');
    assert.equal(notify[0].body.handle, HANDLE);
    const relay = notify[0].body.relay as Record<string, string>;
    assert.equal(relay.sessionId, 'sid-1');
    assert.equal(relay.brokerUrl, 'wss://relay.example/relay');
    assert.equal(relay.clientId, 'c1');
    assert.equal(relay.appName, undefined);
    assert.equal(notify[0].body.pushToken, undefined);
}));

test('a phone token still goes to the relay', withFakes(async (calls) => {
    const auth = new PrivasysAuth(config);
    const wait = auth.notifyAndWait('ExponentPushToken[x]', 'sid-2');
    await new Promise((r) => setTimeout(r, 50));
    auth.destroy();
    wait.catch(() => {});
    const notify = calls.filter((c) => c.url.endsWith('/notify'));
    assert.equal(notify.length, 1);
    assert.equal(notify[0].url, 'https://relay.example/notify');
    assert.equal(notify[0].body.pushToken, 'ExponentPushToken[x]');
}));

test('a reach handle with no notify endpoint is refused, not sent to the relay', withFakes(async (calls) => {
    const { notifyUrl: _drop, ...rest } = config as { notifyUrl?: string };
    const auth = new PrivasysAuth(rest as ConstructorParameters<typeof PrivasysAuth>[0]);
    await assert.rejects(auth.notifyAndWait(HANDLE, 'sid-3'), /no notify endpoint/);
    auth.destroy();
    assert.equal(calls.filter((c) => c.url.endsWith('/notify')).length, 0);
}));

test('a reach handle replaces this site\'s other handles and the same phone\'s token', () => {
    store.clear();
    const m = new SessionManager();
    m.saveDeviceHint('ExponentPushToken[a]', 'wss://b', 'Ada’s iPhone');
    m.saveDeviceHint('ExponentPushToken[b]', 'wss://b', 'Ada’s iPad');
    const old = 'prh1.BBBBBBBBBBBBBBBBBBBBBB';
    assert.deepEqual(m.saveDeviceHint(old, 'wss://b', 'Ada’s iPad'), []);
    assert.deepEqual(m.getDevices().map((d) => d.pushToken).sort(), ['ExponentPushToken[a]', old].sort());
    // A new handle from the iPhone: the old handle and the iPhone's token go.
    assert.deepEqual(m.saveDeviceHint(HANDLE, 'wss://b', 'Ada’s iPhone'), [old]);
    assert.deepEqual(m.getDevices().map((d) => d.pushToken), [HANDLE]);
    // A phone token replaces nothing.
    assert.deepEqual(m.saveDeviceHint('ExponentPushToken[c]', 'wss://b', 'Other'), []);
    assert.equal(m.getDevices().length, 2);
});
