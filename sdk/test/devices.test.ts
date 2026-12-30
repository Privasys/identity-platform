import { test } from 'node:test';
import assert from 'node:assert/strict';
import { SessionManager, deviceLabel } from '../src/session';

const store = new Map<string, string>();
(globalThis as unknown as { localStorage: Storage }).localStorage = {
    getItem: (k: string) => store.get(k) ?? null,
    setItem: (k: string, v: string) => { store.set(k, v); },
    removeItem: (k: string) => { store.delete(k); },
    clear: () => store.clear(),
    key: () => null,
    length: 0,
} as Storage;

test('several wallets are remembered, the last used first', async () => {
    store.clear();
    const m = new SessionManager();
    m.saveDeviceHint('phone-a', 'wss://b', 'Ada’s iPhone');
    await new Promise((r) => setTimeout(r, 5));
    m.saveDeviceHint('phone-b', 'wss://b');
    assert.deepEqual(m.getDevices().map((d) => d.pushToken), ['phone-b', 'phone-a']);
    assert.equal(m.getDeviceHint()?.pushToken, 'phone-b');

    // Using the first again brings it to the front, and keeps its name and first date.
    const added = m.getDevices().find((d) => d.pushToken === 'phone-a')!.addedAt;
    await new Promise((r) => setTimeout(r, 5));
    m.saveDeviceHint('phone-a', '');
    const [first] = m.getDevices();
    assert.equal(first.pushToken, 'phone-a');
    assert.equal(first.label, 'Ada’s iPhone');
    assert.equal(first.addedAt, added);
    assert.equal(first.brokerUrl, 'wss://b');
    assert.equal(m.getDevices().length, 2);
});

test('forgetting one wallet leaves the others', () => {
    store.clear();
    const m = new SessionManager();
    m.saveDeviceHint('phone-a', 'wss://b');
    m.saveDeviceHint('phone-b', 'wss://b');
    m.forgetDevice('phone-a');
    assert.deepEqual(m.getDevices().map((d) => d.pushToken), ['phone-b']);
    m.forgetDevice('phone-b');
    assert.deepEqual(m.getDevices(), []);
    assert.equal(store.has('privasys_device_hints'), false);
});

test('a wallet is called by its name, else by the day it was added', () => {
    store.clear();
    store.set('privasys_device_hints', JSON.stringify([{ pushToken: 'old', brokerUrl: 'wss://b', updatedAt: Date.UTC(2026, 10, 13) }]));
    const m = new SessionManager();
    assert.equal(deviceLabel(m.getDevices()[0]), 'Phone added 13 Nov');
    m.saveDeviceHint('new', 'wss://b', 'Work phone');
    assert.deepEqual(m.getDevices().map((d) => d.pushToken), ['new', 'old']);
    assert.equal(deviceLabel(m.getDevices()[0]), 'Work phone');
});

test('remembered wallets stored as anything but a list read as none', () => {
    store.clear();
    store.set('privasys_device_hints', JSON.stringify({ pushToken: 'old', brokerUrl: 'wss://b', updatedAt: 1 }));
    assert.deepEqual(new SessionManager().getDevices(), []);
});

test('no more than eight wallets are kept', () => {
    store.clear();
    const m = new SessionManager();
    for (let i = 0; i < 12; i++) m.saveDeviceHint(`phone-${i}`, 'wss://b');
    assert.equal(m.getDevices().length, 8);
});

test("a wallet's name for its phone is kept as one line of plain text", async () => {
    const { cleanDeviceLabel } = await import('../src/session');
    assert.equal(cleanDeviceLabel('  iPhone 15 Pro  '), 'iPhone 15 Pro');
    assert.equal(cleanDeviceLabel('Pixel\n8\tPro'), 'Pixel 8 Pro');
    assert.equal(cleanDeviceLabel('x'.repeat(200))?.length, 80);
    for (const bad of [undefined, null, 42, {}, '', '   ']) assert.equal(cleanDeviceLabel(bad), undefined);
    // Markup stays text: the gate sets it as a text node.
    assert.equal(cleanDeviceLabel('<img src=x onerror=alert(1)>'), '<img src=x onerror=alert(1)>');
});

test('a sign-in notifies its own session\'s wallet, else the one last remembered, never another session\'s', () => {
    store.clear();
    const m = new SessionManager();
    const key = (clientId: string) => ({ platform: 'p', rpId: 'r', clientId });
    const put = (clientId: string, pushToken: string, authenticatedAt: number) => m.store(key(clientId),
        { token: 't', rpId: 'r', authenticatedAt, pushToken, brokerUrl: 'wss://b', clientId, scope: 'openid' });
    put('other', 'stale', 2);
    assert.equal(m.findPushToken(key('site')), undefined, 'nothing remembered: no notification');
    put('site', 'fresh', 1);
    m.saveDeviceHint('fresh', 'wss://b');
    assert.equal(m.findPushToken(key('site')), 'fresh');
    m.remove(key('site'));
    assert.equal(m.findPushToken(key('site')), 'fresh', 'a sign-out keeps the remembered wallet');
});
