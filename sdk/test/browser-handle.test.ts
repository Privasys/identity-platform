// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

import { PrivasysAuth } from '../src/client';
import { finishOnSuccess } from '../src/gate-headless';
import { forSiteStorage, isBrowserHandle, isNotifyHandle, isReachHandle, isRelayToken } from '../src/reach-handle';
import { SessionManager, deviceLabel } from '../src/session';

const ORIGIN = 'https://privasys.id';
const BROWSER = 'prb1.BBBBBBBBBBBBBBBBBBBBBB';
const SITE = 'prh1.AAAAAAAAAAAAAAAAAAAAAA';
const PHONE = 'ExponentPushToken[old-phone]';

const store = new Map<string, string>();
(globalThis as unknown as { localStorage: Storage }).localStorage = {
    getItem: (k: string) => store.get(k) ?? null,
    setItem: (k: string, v: string) => { store.set(k, v); },
    removeItem: (k: string) => { store.delete(k); },
    clear: () => store.clear(),
    key: () => null,
    length: 0,
} as Storage;

const src = (p: string) => readFileSync(new URL(`../src/${p}`, import.meta.url), 'utf8').replace(/\r\n/g, '\n');

test('a browser handle is prb1. and base64url, and no reach handle', () => {
    assert.ok(isBrowserHandle(BROWSER));
    assert.equal(isReachHandle(BROWSER), false);
    assert.equal(isBrowserHandle(SITE), false);
    for (const v of ['', 'prb1.', 'prb1.short', PHONE, 'prb1.' + 'a'.repeat(65), 42, undefined]) {
        assert.equal(isBrowserHandle(v), false, String(v));
    }
    assert.ok(isNotifyHandle(BROWSER) && isNotifyHandle(SITE));
    assert.equal(isNotifyHandle(PHONE), false);
});

test('neither handle, nor the start of one, is a token for the relay', () => {
    assert.ok(isRelayToken(PHONE));
    for (const v of [BROWSER, SITE, 'prb1.', 'prb1.short', 'prh1.', '', undefined, null, 42]) {
        assert.equal(isRelayToken(v), false, String(v));
    }
});

test('a site keeps anything but a browser handle', () => {
    assert.equal(forSiteStorage(BROWSER), undefined);
    assert.equal(forSiteStorage('prb1.short'), undefined);
    assert.equal(forSiteStorage(SITE), SITE);
    assert.equal(forSiteStorage(PHONE), PHONE);
    assert.equal(forSiteStorage(undefined), undefined);
});

test('a browser handle enters storage by saveBrowserEntry only, and that takes nothing else', () => {
    store.clear();
    const m = new SessionManager();
    assert.deepEqual(m.saveDeviceHint(BROWSER, 'wss://b', 'iPhone 15'), []);
    m.saveDeviceHint('prb1.short', 'wss://b');
    assert.equal(m.getDevices().length, 0, 'saveDeviceHint kept a browser handle');
    m.saveBrowserEntry(SITE, 'wss://b');
    m.saveBrowserEntry(PHONE, 'wss://b');
    assert.equal(m.getDevices().length, 0, 'saveBrowserEntry kept something else');
    m.saveBrowserEntry(BROWSER, 'wss://b', 'iPhone 15');
    assert.deepEqual(m.getDevices().map((d) => d.pushToken), [BROWSER]);
});

test('the entry is named for the account, and the phone is how it was added', () => {
    assert.equal(deviceLabel({ pushToken: BROWSER, label: 'iPhone 15', updatedAt: 0 }), 'Privasys ID · added with iPhone 15');
    assert.equal(deviceLabel({ pushToken: BROWSER, updatedAt: 0 }), 'Privasys ID');
    assert.equal(deviceLabel({ pushToken: PHONE, label: 'iPhone 12 Pro', updatedAt: 0 }), 'iPhone 12 Pro');
});

test('a browser handle is notified at privasys.id, never at the relay', async () => {
    const realFetch = globalThis.fetch;
    const realWS = (globalThis as { WebSocket?: unknown }).WebSocket;
    const calls: { url: string; body: Record<string, unknown> }[] = [];
    globalThis.fetch = (async (url: unknown, init?: { body?: unknown }) => {
        calls.push({ url: String(url), body: JSON.parse(String(init?.body)) });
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
        const auth = new PrivasysAuth({
            rpId: 'privasys.id', brokerUrl: 'wss://relay.example/relay', appName: 'Shop',
            clientId: 'c1', notifyUrl: `${ORIGIN}/session/notify`,
        } as ConstructorParameters<typeof PrivasysAuth>[0]);
        const wait = auth.notifyAndWait(BROWSER, 'sid-1');
        await new Promise((r) => setTimeout(r, 50));
        auth.destroy();
        wait.catch(() => {});
        const notify = calls.filter((c) => c.url.endsWith('/notify'));
        assert.equal(notify.length, 1);
        assert.equal(notify[0].url, `${ORIGIN}/session/notify`);
        assert.equal(notify[0].body.handle, BROWSER);
        assert.equal(JSON.stringify(calls.filter((c) => !c.url.startsWith(ORIGIN))).includes(BROWSER), false);
        // And a malformed one goes nowhere.
        calls.length = 0;
        await assert.rejects(new PrivasysAuth({
            rpId: 'privasys.id', brokerUrl: 'wss://relay.example/relay', appName: 'Shop', clientId: 'c1',
        } as ConstructorParameters<typeof PrivasysAuth>[0]).notifyAndWait('prb1.short', 'sid-2'));
        // (The request's descriptor is published to the relay as for any push; it names no token.)
        assert.equal(calls.filter((c) => c.url.endsWith('/notify')).length, 0);
        assert.equal(JSON.stringify(calls).includes('prb1.'), false);
    } finally {
        globalThis.fetch = realFetch;
        (globalThis as { WebSocket?: unknown }).WebSocket = realWS;
    }
});

test('the gate tells of all phones once, in a gate the person sees', () => {
    assert.deepEqual(finishOnSuccess({ pushToken: 'p', viaPush: true, offer: true }), { now: false });
    assert.deepEqual(finishOnSuccess({ pushToken: 'p', viaPush: true, offer: true, headless: true }), { now: true, trust: true });
    assert.deepEqual(finishOnSuccess({ pushToken: 'p', viaPush: true }), { now: true, trust: true });
    // A notification the person did not answer (they scanned): asked, as a first sign-in is.
    assert.deepEqual(finishOnSuccess({ pushToken: 'p', viaPush: false, deviceTrusted: false }), { now: false });
});

// ── The popup and the frame, as two windows of one origin ────────────────

interface FakeWindow {
    name: string;
    listeners: ((ev: unknown) => void)[];
    closed: boolean;
    opener: FakeWindow | null;
    parent: unknown;
    length: number;
    addEventListener(type: string, fn: (ev: unknown) => void): void;
    removeEventListener(type: string, fn: (ev: unknown) => void): void;
    postMessage(data: unknown, target: string): void;
    close(): void;
}

test('a press keeps the popup waiting; it stores the handle, drops the account’s old entries, and every message stays on this origin', async () => {
    store.clear();
    const realSetTimeout = globalThis.setTimeout;
    const realFetch = globalThis.fetch;
    const g = globalThis as unknown as { window: unknown; location: unknown; setTimeout: unknown };
    g.setTimeout = ((fn: () => void, ms?: number) => { const t = realSetTimeout(fn, ms); t.unref(); return t; }) as typeof setTimeout;
    g.location = { origin: ORIGIN, pathname: '/auth/v1/' };
    const posted: { to: string; target: string; data: Record<string, unknown> }[] = [];
    let current: FakeWindow;
    const mk = (name: string): FakeWindow => {
        const w: FakeWindow = {
            name, listeners: [], closed: false, opener: null, parent: {}, length: 0,
            addEventListener: (_t, fn) => { w.listeners.push(fn); },
            removeEventListener: (_t, fn) => { w.listeners = w.listeners.filter((l) => l !== fn); },
            postMessage: (data, target) => {
                const from = current;
                posted.push({ to: name, target, data: data as Record<string, unknown> });
                queueMicrotask(() => {
                    if (w.closed) return;
                    const before = current;
                    current = w; g.window = w;
                    for (const l of [...w.listeners]) l({ data, origin: ORIGIN, source: from });
                    current = before; g.window = before;
                });
            },
            close: () => { w.closed = true; },
        };
        return w;
    };
    const frame = mk('frame'), popup = mk('popup');
    popup.opener = frame;
    current = frame; g.window = frame;
    const fetched: { url: string; body: Record<string, unknown> }[] = [];
    globalThis.fetch = (async (url: unknown, init?: { body?: unknown }) => {
        const body = JSON.parse(String(init?.body));
        fetched.push({ url: String(url), body });
        // privasys.id: the old phone is this account's; the other account's entry is not.
        return new Response(JSON.stringify({ handles: [], tokens: [PHONE, 'never-sent'] }), { status: 200 });
    }) as typeof fetch;
    try {
        const { holdDevicePopup, runDevicePopup, askDevicePopup, browserEntryAsked } = await import('../src/frame-host/device-popup');
        const { sessions } = await import('../src/frame-host/page-scope');
        const OTHER = 'ExponentPushToken[another-account]';
        sessions.saveDeviceHint(PHONE, 'wss://b', 'iPhone 12 Pro');
        sessions.saveDeviceHint(OTHER, 'wss://b', 'Pixel');

        const open = (): boolean => {
            current = popup; g.window = popup;
            runDevicePopup();
            current = frame; g.window = frame;
            return true;
        };
        const held = holdDevicePopup(open);
        await new Promise((r) => realSetTimeout(r, 20));
        assert.equal(popup.closed, false, 'a held popup waits');
        assert.equal(store.get('privasys_browser_entry_asked'), '1');

        await held.send({ op: 'store', pushToken: BROWSER, brokerUrl: 'wss://relay.privasys.org/relay', label: 'iPhone 15' });
        assert.equal(popup.closed, true);
        assert.deepEqual(sessions.getDevices().map((d) => d.pushToken).sort(), [OTHER, BROWSER].sort());
        assert.equal(fetched.length, 1);
        assert.equal(fetched[0].url, `${ORIGIN}/session/browser-handle/replaces`);
        assert.deepEqual(fetched[0].body, { handle: BROWSER, handles: [], tokens: [OTHER, PHONE] });

        // Every message, both ways, named this origin as its target.
        assert.ok(posted.length >= 4);
        for (const m of posted) assert.equal(m.target, ORIGIN, `${m.data.type} to ${m.to}`);
        // The handle went to the popup only.
        for (const m of posted.filter((x) => JSON.stringify(x.data).includes(BROWSER))) assert.equal(m.to, 'popup');

        // A later read gives the entry under the account's name, and says the person was asked.
        const popup2 = mk('popup2');
        popup2.opener = frame;
        const found = await askDevicePopup(() => {
            current = popup2; g.window = popup2;
            runDevicePopup();
            current = frame; g.window = frame;
            return true;
        }, { op: 'read' });
        assert.equal(found.find((d) => d.pushToken === BROWSER)?.label, 'Privasys ID · added with iPhone 15');
        assert.equal(browserEntryAsked(), true);

        // Nothing to store after all: the popup closes and keeps nothing.
        const popup3 = mk('popup3');
        popup3.opener = frame;
        const before = store.get('privasys_device_hints');
        const held3 = holdDevicePopup(() => {
            current = popup3; g.window = popup3;
            runDevicePopup();
            current = frame; g.window = frame;
            return true;
        });
        await new Promise((r) => realSetTimeout(r, 20));
        held3.cancel();
        await new Promise((r) => realSetTimeout(r, 20));
        assert.equal(popup3.closed, true);
        assert.equal(store.get('privasys_device_hints'), before);
    } finally {
        globalThis.fetch = realFetch;
        g.setTimeout = realSetTimeout;
    }
});

// ── Where the handle may go, checked in the source ───────────────────────

test('every message of the device popup names this origin, never "*"', () => {
    const popup = src('frame-host/device-popup.ts');
    const posts = popup.match(/postMessage\([^;]*;/g) ?? [];
    assert.ok(posts.length >= 4);
    for (const p of posts) assert.match(p, /, own\);$/, p);
    assert.doesNotMatch(popup, /['"]\*['"]/);
});

test('nothing the frame posts to the page carries a push token or a handle', () => {
    const ceremony = src('frame-host/ceremony.ts');
    const posts = ceremony.match(/window\.parent\.postMessage\([\s\S]*?parentOrigin,?\s*\);/g) ?? [];
    assert.ok(posts.length >= 10);
    for (const p of posts) assert.doesNotMatch(p, /pushToken|[hH]andle|uiResult\b(?!\?\.method)/, p.slice(0, 160));
});

test('the frame strips a browser handle before anything of the sign-in is kept, and asks for one with its key only', () => {
    const ceremony = src('frame-host/ceremony.ts');
    const strip = ceremony.indexOf('uiResult.pushToken = forSiteStorage(uiResult.pushToken);');
    const firstKeep = Math.min(...['sessions.saveDeviceHint(', 'sessions.store('].map((k) => ceremony.indexOf(k, strip)));
    assert.ok(strip > 0 && firstKeep > strip);
    assert.equal(ceremony.slice(0, strip).includes('sessions.saveDeviceHint('), false);
    assert.equal(ceremony.slice(0, strip).includes('sessions.store('), false);
    // The request for a handle: a proof by the frame's key, to this one path.
    assert.match(ceremony, /postWithProof\(`\$\{idpBase\}\/session\/browser-handle`/);
    assert.doesNotMatch(ceremony, /fetch\(`\$\{idpBase\}\/session\/browser-handle/);
    // What it receives goes to the held popup, and nowhere else.
    const settle = ceremony.slice(ceremony.indexOf('async function settleBrowserEntry'), ceremony.indexOf('function forgetHandles'));
    assert.equal(settle.split('handle').filter((_, i) => i > 0).length > 0, true);
    assert.doesNotMatch(settle, /sessions\.|localStorage|window\.parent|console\./);
    // saveBrowserEntry has one caller, the popup.
    for (const f of ['frame-host/ceremony.ts', 'ui/auth-ui.ts', 'client.ts', 'frame-host/sealed-bridge.ts', 'frame-host/renewal.ts']) {
        assert.equal(src(f).includes('saveBrowserEntry'), false, f);
    }
    assert.ok(src('frame-host/device-popup.ts').includes('sessions.saveBrowserEntry('));
});

test('the gate never hands a browser handle on as the sign-in’s token', () => {
    const gate = src('ui/auth-ui.ts');
    assert.doesNotMatch(gate, /this\.pushToken = (result\.pushToken \|\| )?this\.pushedTo;/);
    assert.equal((gate.match(/forSiteStorage\(this\.pushedTo\)/g) ?? []).length, 2);
});
